package main

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/textproto"
	"strings"
	"time"
)

const forbiddenPage = `<!DOCTYPE HTML PUBLIC "-//IETF//DTD HTML 2.0//EN">
<html><head>
<title>%[1]s</title>
</head><body>
<h1>%[2]s</h1>
<p>%[3]s</p>
<hr>
<address>%[4]s Server at %[5]s Port %[6]d</address>
</body></html>
`

// serveHTTP answers one request with 403. The response is written by hand
// because net/http's header order does not look like Apache's.
func serveHTTP(s *session) {
	req, err := http.ReadRequest(s.r)
	if err != nil {
		if err != io.EOF {
			s.event("bad_request", "error", err.Error())
			s.httpError("400 Bad Request", "Bad Request",
				"Your browser sent a request that this server could not understand.<br />", true)
		}
		return
	}
	if s.srv.certs.http01 != nil && !s.tls && strings.HasPrefix(req.URL.Path, "/.well-known/acme-challenge/") {
		s.event("acme_challenge", "path", req.URL.Path)
		// autocert compares the Host header without expecting a port.
		if host, _, err := net.SplitHostPort(req.Host); err == nil {
			req.Host = host
		}
		w := &recorder{header: http.Header{}, status: http.StatusOK}
		s.srv.certs.http01.ServeHTTP(w, req)
		s.printf("HTTP/1.1 %d %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
			w.status, http.StatusText(w.status), w.body.Len(), w.body.Bytes())
		return
	}

	kv := []any{"method", req.Method, "host", req.Host, "uri", req.RequestURI, "user_agent", req.UserAgent()}
	body, _ := io.ReadAll(io.LimitReader(req.Body, maxLog))
	if len(body) > 0 {
		// A body can hold a login form, so it counts as a credential.
		kv = append(kv, "body", s.srv.secret(quote(body)))
	}
	s.event("request", kv...)
	if user, pass, ok := req.BasicAuth(); ok {
		s.auth(user, pass)
	}
	io.Copy(io.Discard, req.Body)
	s.httpError("403 Forbidden", "Forbidden",
		"You don't have permission to access this resource.", req.Method != http.MethodHead)
}

func (s *session) httpError(status, title, text string, withBody bool) {
	page := fmt.Sprintf(forbiddenPage, status, title, text, s.p.banner, s.srv.host, s.port)
	s.printf("HTTP/1.1 %s\r\nDate: %s\r\nServer: %s\r\nContent-Length: %d\r\n"+
		"Connection: close\r\nContent-Type: text/html; charset=iso-8859-1\r\n\r\n",
		status, time.Now().UTC().Format(http.TimeFormat), s.p.banner, len(page))
	if withBody {
		io.WriteString(s.Conn, page)
	}
}

// recorder captures the ACME challenge response.
type recorder struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (r *recorder) Header() http.Header         { return r.header }
func (r *recorder) WriteHeader(status int)      { r.status = status }
func (r *recorder) Write(b []byte) (int, error) { return r.body.Write(b) }

// serveRTSP demands a login for everything. RTSP is one of the places SDP is
// used: a DESCRIBE would return an SDP document.
func serveRTSP(s *session) {
	for {
		line, err := s.readLine()
		if err != nil {
			return
		}
		if line == "" {
			continue
		}
		h, err := textproto.NewReader(s.r).ReadMIMEHeader()
		if err != nil {
			return
		}
		f := strings.Fields(line)
		if len(f) != 3 || !strings.HasPrefix(f[2], "RTSP/") {
			s.event("bad_request", "line", quote([]byte(line)))
			s.printf("RTSP/1.0 400 Bad Request\r\nServer: %s\r\n\r\n", s.p.banner)
			return
		}
		s.event("request", "method", f[0], "uri", f[1], "user_agent", h.Get("User-Agent"))
		if a := h.Get("Authorization"); a != "" {
			user, pass, ok := (&http.Request{Header: http.Header{"Authorization": {a}}}).BasicAuth()
			if !ok {
				user = authParam(a, "username")
			}
			s.auth(user, pass)
		}
		s.printf("RTSP/1.0 401 Unauthorized\r\nCSeq: %s\r\nWWW-Authenticate: Basic realm=\"%s\"\r\nServer: %s\r\nDate: %s\r\n\r\n",
			h.Get("CSeq"), s.srv.host, s.p.banner, time.Now().UTC().Format(http.TimeFormat))
	}
}
