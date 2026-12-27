package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/url"
	"os"
	"strconv"
	"sync/atomic"
	"time"
)

const (
	maxField      = 4096 // longest text value in a log line; visitors control these
	maxDatagram   = 8192
	syslogBacklog = 1000 // lines kept while the syslog server is unreachable
)

func newLogger(w io.Writer) *slog.Logger {
	return slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{
		ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
			if len(groups) == 0 && a.Key == slog.MessageKey {
				a.Key = "event"
			}
			if a.Value.Kind() == slog.KindString && len(a.Value.String()) > maxField {
				a.Value = slog.StringValue(a.Value.String()[:maxField] + "[truncated]")
			}
			return a
		},
	}))
}

// fanout copies each log line to every sink. Unlike io.MultiWriter it carries
// on when one of them fails.
type fanout []io.Writer

func (f fanout) Write(line []byte) (int, error) {
	for _, w := range f {
		w.Write(line)
	}
	return len(line), nil
}

// openLog returns a logger for stdout plus the optional file and syslog server,
// and a function that flushes it. Problems with those two go to stdout only.
func openLog(stdout io.Writer) (*slog.Logger, func(), error) {
	notice := newLogger(stdout)
	sinks := fanout{stdout}
	flush := func() {}

	if path := env("LOG_FILE", ""); path != "" {
		size, err := strconv.ParseInt(env("LOG_MAX_SIZE_MB", "10"), 10, 32)
		if err != nil || size < 1 {
			return nil, nil, errors.New("LOG_MAX_SIZE_MB: want a positive number")
		}
		files, err := strconv.Atoi(env("LOG_MAX_FILES", "10"))
		if err != nil || files < 1 {
			return nil, nil, errors.New("LOG_MAX_FILES: want a positive number")
		}
		f := &logFile{path: path, max: size << 20, files: files, notice: notice}
		if err := f.open(); err != nil {
			return nil, nil, fmt.Errorf("LOG_FILE: %w", err)
		}
		sinks = append(sinks, f)
	}
	if addr := env("SYSLOG_ADDRESS", ""); addr != "" {
		s, err := newSyslog(addr, notice)
		if err != nil {
			return nil, nil, err
		}
		go s.run()
		flush = s.close
		sinks = append(sinks, s)
	}
	return newLogger(sinks), flush, nil
}

// logFile appends to path and keeps older files as path.1, path.2 and so on.
// The logger serialises calls to Write.
type logFile struct {
	path   string
	max    int64
	files  int // including the current one
	notice *slog.Logger
	f      *os.File
	size   int64
	failed bool
}

func (l *logFile) open() error {
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		return err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	l.f, l.size = f, st.Size()
	return nil
}

func (l *logFile) rotate() error {
	l.f.Close()
	l.f = nil
	if l.files == 1 {
		if err := os.Remove(l.path); err != nil {
			return err
		}
	}
	for i := l.files - 1; i > 0; i-- {
		from := l.path
		if i > 1 {
			from += "." + strconv.Itoa(i-1)
		}
		if err := os.Rename(from, l.path+"."+strconv.Itoa(i)); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return l.open()
}

func (l *logFile) Write(line []byte) (int, error) {
	n, err := l.write(line)
	if err != nil && !l.failed {
		l.notice.Error("log_file_failed", "file", l.path, "error", err.Error())
	}
	l.failed = err != nil
	return n, err
}

func (l *logFile) write(line []byte) (int, error) {
	if l.f == nil {
		if err := l.open(); err != nil {
			return 0, err
		}
	}
	if l.size > 0 && l.size+int64(len(line)) > l.max {
		if err := l.rotate(); err != nil {
			return 0, err
		}
	}
	n, err := l.f.Write(line)
	l.size += int64(n)
	return n, err
}

// syslog forwards lines as RFC 5424 messages from a background goroutine, so
// that a slow or absent server never holds up the honeypot.
type syslog struct {
	network, addr string
	tls           *tls.Config
	host          string
	facility      int
	notice        *slog.Logger
	queue         chan []byte
	dropped       atomic.Int64
	closing       chan struct{}
	done          chan struct{}
	conn          net.Conn
}

var syslogFacilities = map[string]int{
	"user": 1, "daemon": 3, "auth": 4, "authpriv": 10,
	"local0": 16, "local1": 17, "local2": 18, "local3": 19,
	"local4": 20, "local5": 21, "local6": 22, "local7": 23,
}

func newSyslog(address string, notice *slog.Logger) (*syslog, error) {
	u, err := url.Parse(address)
	if err != nil || u.Hostname() == "" {
		return nil, errors.New("SYSLOG_ADDRESS: want udp://host:514, tcp://host:601 or tls://host:6514")
	}
	s := &syslog{network: "tcp", notice: notice, queue: make(chan []byte, syslogBacklog),
		closing: make(chan struct{}), done: make(chan struct{})}
	port := u.Port()
	def := ""
	switch u.Scheme {
	case "udp":
		s.network, def = "udp", "514"
	case "tcp":
		def = "601"
	case "tls":
		def = "6514"
		s.tls = &tls.Config{ServerName: u.Hostname()}
		if file := env("SYSLOG_CA_FILE", ""); file != "" {
			if s.tls.RootCAs, err = loadCA(file); err != nil {
				return nil, fmt.Errorf("SYSLOG_CA_FILE: %w", err)
			}
		}
	default:
		return nil, fmt.Errorf("SYSLOG_ADDRESS: %q is not udp, tcp or tls", u.Scheme)
	}
	if port == "" {
		port = def
	}
	s.addr = net.JoinHostPort(u.Hostname(), port)
	facility := env("SYSLOG_FACILITY", "local0")
	var ok bool
	if s.facility, ok = syslogFacilities[facility]; !ok {
		return nil, fmt.Errorf("SYSLOG_FACILITY: unknown facility %q", facility)
	}
	s.host = serverName()
	if s.host == "" {
		s.host = "-"
	}
	return s, nil
}

func loadCA(file string) (*x509.CertPool, error) {
	pem, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, errors.New("no certificate found")
	}
	return pool, nil
}

func (s *syslog) Write(line []byte) (int, error) {
	select {
	case s.queue <- s.format(line):
	default:
		s.dropped.Add(1)
	}
	return len(line), nil
}

func (s *syslog) format(line []byte) []byte {
	severity := 6 // informational
	// The level directly follows the timestamp, before anything a visitor sent.
	switch head := line[:min(len(line), 80)]; {
	case bytes.Contains(head, []byte(`"level":"ERROR"`)):
		severity = 3
	case bytes.Contains(head, []byte(`"level":"WARN"`)):
		severity = 4
	}
	msg := fmt.Appendf(nil, "<%d>1 %s %s nectarine %d - - %s", s.facility*8+severity,
		time.Now().Format("2006-01-02T15:04:05.000000Z07:00"), s.host, os.Getpid(), bytes.TrimRight(line, "\n"))
	if s.network == "udp" {
		return msg[:min(len(msg), maxDatagram)]
	}
	// Octet counting, RFC 5425 and RFC 6587.
	return append(strconv.AppendInt(nil, int64(len(msg)), 10), append([]byte{' '}, msg...)...)
}

func (s *syslog) dial() error {
	d := &net.Dialer{Timeout: 5 * time.Second}
	var c net.Conn
	var err error
	if s.tls != nil {
		c, err = tls.DialWithDialer(d, s.network, s.addr, s.tls)
	} else {
		c, err = d.Dial(s.network, s.addr)
	}
	if err != nil {
		return err
	}
	if s.network == "tcp" {
		// Syslog servers never answer, so a read only returns when the
		// connection ends. Closing it makes the next write fail at once.
		go func() {
			io.Copy(io.Discard, c)
			c.Close()
		}()
	}
	s.conn = c
	return nil
}

func (s *syslog) send(msg []byte) error {
	if s.conn == nil {
		if err := s.dial(); err != nil {
			return err
		}
	}
	s.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if _, err := s.conn.Write(msg); err != nil {
		s.conn.Close()
		s.conn = nil
		return err
	}
	return nil
}

func (s *syslog) run() {
	defer close(s.done)
	for {
		var msg []byte
		select {
		case msg = <-s.queue:
		default:
			select {
			case msg = <-s.queue:
			case <-s.closing:
				return
			}
		}
		if !s.deliver(msg) {
			return
		}
	}
}

// deliver retries until msg is sent. It reports false if the program is
// stopping and the server is unreachable.
func (s *syslog) deliver(msg []byte) bool {
	failed := false
	for wait := 250 * time.Millisecond; ; wait = min(2*wait, 30*time.Second) {
		err := s.send(msg)
		if err == nil {
			if n := s.dropped.Swap(0); failed || n > 0 {
				s.notice.Info("syslog_recovered", "server", s.addr, "lines_lost", n)
			}
			return true
		}
		if !failed {
			failed = true
			s.notice.Error("syslog_failed", "server", s.addr, "error", err.Error())
		}
		select {
		case <-s.closing:
			return false
		case <-time.After(wait):
		}
	}
}

// close gives queued lines a moment to leave.
func (s *syslog) close() {
	close(s.closing)
	select {
	case <-s.done:
	case <-time.After(3 * time.Second):
	}
}
