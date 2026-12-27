package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLogRotation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.log")
	f := &logFile{path: path, max: 100, files: 3, notice: newLogger(io.Discard)}
	for i := range 10 {
		if _, err := fmt.Fprintf(f, "%059d\n", i); err != nil {
			t.Fatal(err)
		}
	}
	for name, want := range map[string]string{path: "9\n", path + ".1": "8\n", path + ".2": "7\n"} {
		if b, _ := os.ReadFile(name); !strings.HasSuffix(string(b), want) || len(b) != 60 {
			t.Errorf("%s holds %q", name, b)
		}
	}
	if _, err := os.Stat(path + ".3"); err == nil {
		t.Error("too many files kept")
	}
}

func TestLongFieldsAreCut(t *testing.T) {
	var b bytes.Buffer
	newLogger(&b).Info("request", "uri", strings.Repeat("a", 1<<20))
	if b.Len() > maxField+200 {
		t.Errorf("log line of %d bytes", b.Len())
	}
}

// readFrame reads one octet-counted message.
func readFrame(t *testing.T, r *bufio.Reader) string {
	t.Helper()
	var n int
	if _, err := fmt.Fscanf(r, "%d ", &n); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func checkSyslog(t *testing.T, msg, pri, event string) {
	t.Helper()
	if !strings.HasPrefix(msg, pri+"1 20") || !strings.Contains(msg, " srv.test nectarine ") ||
		!strings.Contains(msg, `"event":"`+event+`"`) || !strings.HasSuffix(msg, "}") {
		t.Errorf("bad message %q", msg)
	}
}

func TestSyslogUDP(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	t.Setenv("SERVER_NAME", "srv.test")
	t.Setenv("SYSLOG_ADDRESS", "udp://"+pc.LocalAddr().String())
	log, flush, err := openLog(io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	log.Error("one")
	flush()
	pc.SetDeadline(time.Now().Add(3 * time.Second))
	b := make([]byte, maxDatagram)
	n, _, err := pc.ReadFrom(b)
	if err != nil {
		t.Fatal(err)
	}
	checkSyslog(t, string(b[:n]), "<131>", "one")
}

// Lines logged before the server exists, and after it drops the connection,
// must still arrive.
func TestSyslogReconnects(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	t.Setenv("SERVER_NAME", "srv.test")
	t.Setenv("SYSLOG_ADDRESS", "tcp://"+addr)
	var out syncBuffer
	log, flush, err := openLog(&out)
	if err != nil {
		t.Fatal(err)
	}
	defer flush()
	log.Info("early")
	time.Sleep(100 * time.Millisecond)
	if ln, err = net.Listen("tcp", addr); err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	for _, event := range []string{"early", "late"} {
		if event == "late" {
			log.Info(event)
		}
		ln.(*net.TCPListener).SetDeadline(time.Now().Add(5 * time.Second))
		c, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(5 * time.Second))
		checkSyslog(t, readFrame(t, bufio.NewReader(c)), "<134>", event)
		c.Close()
		time.Sleep(100 * time.Millisecond)
	}
	if !strings.Contains(out.String(), "syslog_failed") || !strings.Contains(out.String(), "syslog_recovered") {
		t.Errorf("outage not reported: %s", out.String())
	}
}

func TestSyslogTLS(t *testing.T) {
	srv, _, _ := testServer(t, "http")
	srv.host = "localhost"
	cert, err := srv.selfSigned()
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{*cert}})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	t.Setenv("SERVER_NAME", "srv.test")
	t.Setenv("SYSLOG_ADDRESS", "tls://localhost:"+port)
	t.Setenv("SYSLOG_CA_FILE", filepath.Join(srv.dataDir, "selfsigned.pem"))
	log, flush, err := openLog(io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	log.Info("secure")
	go flush()
	c, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(5 * time.Second))
	checkSyslog(t, readFrame(t, bufio.NewReader(c)), "<134>", "secure")
}

func TestLogSettingsAreChecked(t *testing.T) {
	for key, value := range map[string]string{
		"SYSLOG_ADDRESS": "192.0.2.10:514",
		"LOG_FILE":       "/does/not/exist/x.log",
	} {
		t.Run(key, func(t *testing.T) {
			t.Setenv(key, value)
			if _, _, err := openLog(io.Discard); err == nil || !strings.Contains(err.Error(), key) {
				t.Errorf("got %v", err)
			}
		})
	}
}
