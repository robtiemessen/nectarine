package main

import (
	"bufio"
	"bytes"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func testServer(t *testing.T, name string) (*server, *protocol, *syncBuffer) {
	t.Helper()
	logs := &syncBuffer{}
	srv := &server{host: "srv.test", dataDir: t.TempDir(), logCreds: true, timeout: 5 * time.Second,
		slots: make(chan struct{}, 8), log: slog.New(slog.NewJSONHandler(logs, nil))}
	var err error
	if srv.certs, err = newCertStore(srv, false, false); err != nil {
		t.Fatal(err)
	}
	for _, p := range protocols() {
		if p.name == name {
			return srv, p, logs
		}
	}
	t.Fatalf("no protocol %q", name)
	return nil, nil, nil
}

func dial(t *testing.T, name string) (net.Conn, *server, *syncBuffer) {
	t.Helper()
	srv, p, logs := testServer(t, name)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go srv.acceptLoop(ln, p)
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(5 * time.Second))
	t.Cleanup(func() { c.Close() })
	return c, srv, logs
}

// Each script is sent at once; the reply and log must contain the given text.
func TestRefusals(t *testing.T) {
	tests := []struct {
		proto, send string
		reply, log  []string
	}{
		{"http", "POST /login HTTP/1.1\r\nHost: x\r\nContent-Length: 7\r\n\r\nu=a&p=b",
			[]string{"HTTP/1.1 403 Forbidden", "Server: Apache/2.4.58"}, []string{"u=a&p=b", "/login"}},
		{"http", "garbage\r\n\r\n", []string{"400 Bad Request"}, []string{"bad_request"}},
		{"ftp", "USER bob\r\nPASS hunter2\r\nLIST\r\nQUIT\r\n",
			[]string{"220 (vsFTPd 3.0.5)", "530 Login incorrect.", "530 Please login"}, []string{"bob", "hunter2"}},
		{"smtp", "EHLO me\r\nAUTH PLAIN AGJvYgBodW50ZXIy\r\nMAIL FROM:<a@b>\r\nRCPT TO:<c@d>\r\nQUIT\r\n",
			[]string{"ESMTP Exim 4.97", "535 ", "550 relay not permitted"}, []string{"bob", "hunter2", "c@d"}},
		{"smtp", "AUTH LOGIN\r\nYm9i\r\naHVudGVyMg==\r\nQUIT\r\n", []string{"334 UGFzc3dvcmQ6", "535 "}, []string{"bob", "hunter2"}},
		{"pop3", "USER bob\r\nPASS hunter2\r\nQUIT\r\n", []string{"-ERR [AUTH]"}, []string{"bob", "hunter2"}},
		{"imap", "a LOGIN {3+}\r\nbob \"hunt\\\"er2\"\r\nb LOGOUT\r\n",
			[]string{"a NO [AUTHENTICATIONFAILED]", "b OK"}, []string{`"bob"`, `hunt\"er2`}},
		{"finger", "root\r\n", []string{"no such user"}, []string{"root"}},
		{"irc", "NICK bob\r\nUSER bob 0 * :Bob\r\n", []string{" 464 bob ", "ERROR :Closing link"}, []string{"bob"}},
		{"telnet", "\xff\xfd\x01bob\r\nhunter2\r\n", []string{"Login incorrect"}, []string{`"bob"`, `"hunter2"`}},
		{"redis", "*2\r\n$4\r\nAUTH\r\n$7\r\nhunter2\r\nINFO\r\nQUIT\r\n",
			[]string{"-WRONGPASS", "-NOAUTH"}, []string{"hunter2", "INFO"}},
		{"rtsp", "DESCRIBE rtsp://x/1 RTSP/1.0\r\nCSeq: 7\r\n\r\n", []string{"401 Unauthorized", "CSeq: 7"}, []string{"DESCRIBE"}},
		// A bind using the four-byte lengths of Windows clients.
		{"ldap", "\x30\x84\x00\x00\x00\x14\x02\x01\x01\x60\x84\x00\x00\x00\x0b\x02\x01\x03\x04\x01a\x80\x03pwd",
			[]string{"\x61\x07\x0a\x01\x31"}, []string{`"pwd"`}},
		{"sip", "INVITE sip:1@x SIP/2.0\r\nVia: SIP/2.0/TCP h;branch=z\r\nFrom: <sip:a@x>\r\nTo: <sip:1@x>\r\n" +
			"Call-ID: 9\r\nCSeq: 1 INVITE\r\nAuthorization: Digest username=\"bob\"\r\nContent-Type: application/sdp\r\nContent-Length: 5\r\n\r\nv=0\r\n",
			[]string{"SIP/2.0 403 Forbidden", "Call-ID: 9"}, []string{"v=0", "bob"}},
	}
	for _, tt := range tests {
		t.Run(tt.proto, func(t *testing.T) {
			c, _, logs := dial(t, tt.proto)
			io.WriteString(c, tt.send)
			c.(*net.TCPConn).CloseWrite()
			got, _ := io.ReadAll(c)
			for _, want := range tt.reply {
				if !strings.Contains(string(got), want) {
					t.Errorf("reply %q lacks %q", got, want)
				}
			}
			for _, want := range tt.log {
				if !strings.Contains(logs.String(), want) {
					t.Errorf("log lacks %q:\n%s", want, logs)
				}
			}
		})
	}
}

func TestLineLimit(t *testing.T) {
	c, _, _ := dial(t, "ftp")
	r := bufio.NewReader(c)
	r.ReadString('\n')
	c.Write(bytes.Repeat([]byte("A"), 3*maxLine))
	if _, err := r.ReadByte(); err == nil {
		t.Error("connection survived an endless line")
	}
}

func TestSecretRedaction(t *testing.T) {
	if got := (&server{}).secret("hunter2"); got != "[redacted]" {
		t.Errorf("got %q", got)
	}
}

func TestSIPNeverAmplifies(t *testing.T) {
	srv, p, _ := testServer(t, "sip")
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go srv.packetLoop(pc, p)
	c, err := net.Dial("udp", pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	head := "REGISTER sip:x SIP/2.0\r\nVia: SIP/2.0/UDP h;rport\r\nFrom: a\r\nTo: b\r\nCall-ID: 1\r\nCSeq: 1 REGISTER\r\n"
	buf := make([]byte, 4096)
	for _, pad := range []int{0, 90, 150, 250, 600} {
		pkt := head + "User-Agent: " + strings.Repeat("x", pad) + "\r\n\r\n"
		io.WriteString(c, pkt)
		c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		n, err := c.Read(buf)
		if n > len(pkt) {
			t.Errorf("%d-byte request got a %d-byte reply", len(pkt), n)
		}
		if pad == 600 && (err != nil || !strings.HasPrefix(string(buf[:n]), "SIP/2.0 401")) {
			t.Errorf("large request got %q, %v", buf[:n], err)
		}
	}
}
