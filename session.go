package main

import (
	"bufio"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

const (
	maxLine  = 4096    // longest accepted protocol line
	maxInput = 1 << 20 // most bytes read from one connection
	maxLog   = 2048    // most payload bytes copied into a log line
)

var errLineTooLong = errors.New("line too long")

// session is one TCP connection to a fake service.
type session struct {
	net.Conn
	r       *bufio.Reader
	srv     *server
	p       *protocol
	id      string
	srcIP   string
	srcPort int
	port    int
	tls     bool
}

func newSession(srv *server, p *protocol, c net.Conn) *session {
	id := make([]byte, 4)
	rand.Read(id)
	s := &session{srv: srv, p: p, id: hex.EncodeToString(id)}
	s.srcIP, s.srcPort = splitAddr(c.RemoteAddr())
	_, s.port = splitAddr(c.LocalAddr())
	s.setConn(c)
	return s
}

func splitAddr(a net.Addr) (string, int) {
	host, port, _ := net.SplitHostPort(a.String())
	n, _ := strconv.Atoi(port)
	return host, n
}

func (s *session) setConn(c net.Conn) {
	s.Conn = c
	s.r = bufio.NewReaderSize(io.LimitReader(c, maxInput), maxLine)
}

func (s *session) serve() {
	defer func() {
		if r := recover(); r != nil {
			s.event("panic", "error", fmt.Sprint(r))
		}
		s.Close()
	}()
	s.SetDeadline(time.Now().Add(s.srv.timeout))
	s.event("connect")
	if s.p.tls && !s.startTLS() {
		return
	}
	s.p.tcp(s)
}

// startTLS upgrades the connection. Anything the client pipelined before the
// handshake is dropped along with the old reader.
func (s *session) startTLS() bool {
	c := tls.Server(s.Conn, s.srv.certs.config(s.p.name == "https"))
	if err := c.Handshake(); err != nil {
		s.event("tls_failed", "error", err.Error())
		return false
	}
	st := c.ConnectionState()
	s.setConn(c)
	s.tls = true
	s.event("tls", "sni", st.ServerName, "version", tls.VersionName(st.Version))
	return true
}

func (s *session) event(name string, kv ...any) {
	s.srv.log.Info(name, append([]any{
		"proto", s.p.name, "conn", s.id,
		"src_ip", s.srcIP, "src_port", s.srcPort, "dst_port", s.port,
	}, kv...)...)
}

// auth logs a login attempt and then stalls, as real services do.
func (s *session) auth(user, pass string, kv ...any) {
	s.event("auth", append([]any{"username", user, "password", s.srv.secret(pass)}, kv...)...)
	time.Sleep(s.srv.failDelay)
}

func (srv *server) secret(v string) string {
	if v == "" || srv.logCreds {
		return v
	}
	return "[redacted]"
}

// quote renders untrusted bytes as bounded printable ASCII.
func quote(b []byte) string {
	if len(b) > maxLog {
		b = b[:maxLog]
	}
	q := strconv.QuoteToASCII(string(b))
	return q[1 : len(q)-1]
}

func (s *session) readLine() (string, error) {
	b, err := s.r.ReadSlice('\n')
	if err == bufio.ErrBufferFull {
		return "", errLineTooLong
	}
	if err != nil && len(b) == 0 {
		return "", err
	}
	return strings.TrimRight(string(b), "\r\n"), nil
}

// command reads a line and splits off its first word, upper-cased.
func (s *session) command() (verb, arg string, err error) {
	line, err := s.readLine()
	if err != nil {
		return "", "", err
	}
	verb, arg, _ = strings.Cut(strings.TrimSpace(line), " ")
	return strings.ToUpper(verb), strings.TrimSpace(arg), nil
}

func (s *session) printf(format string, a ...any) {
	fmt.Fprintf(s.Conn, format, a...)
}

// reply writes one CRLF-terminated line.
func (s *session) reply(format string, a ...any) {
	s.printf(format+"\r\n", a...)
}
