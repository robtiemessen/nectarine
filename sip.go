package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"net/textproto"
	"strconv"
	"strings"
)

// SDP has no port of its own: it is the body in which a SIP INVITE describes
// its media streams, and it is logged from there.

type sipRequest struct {
	method, uri string
	header      textproto.MIMEHeader
	body        []byte
}

var sipCompact = map[string]string{
	"V": "Via", "F": "From", "T": "To", "I": "Call-Id", "L": "Content-Length", "C": "Content-Type",
}

func readSIP(r *bufio.Reader) (*sipRequest, error) {
	tp := textproto.NewReader(r)
	var line string
	for line == "" { // blank lines are keep-alives
		var err error
		if line, err = tp.ReadLine(); err != nil {
			return nil, err
		}
	}
	f := strings.Fields(line)
	if len(f) != 3 || f[2] != "SIP/2.0" {
		return nil, fmt.Errorf("not a SIP request: %s", quote([]byte(line)))
	}
	h, err := tp.ReadMIMEHeader()
	if err != nil && err != io.EOF {
		return nil, err
	}
	for short, long := range sipCompact {
		if v, ok := h[short]; ok {
			h[long] = append(h[long], v...)
		}
	}
	req := &sipRequest{method: f[0], uri: f[1], header: h}
	if n, _ := strconv.Atoi(h.Get("Content-Length")); n > 0 {
		if n > maxInput {
			return nil, fmt.Errorf("body of %d bytes", n)
		}
		req.body, _ = io.ReadAll(io.LimitReader(r, int64(n)))
	}
	return req, nil
}

func (q *sipRequest) logFields() []any {
	kv := []any{"method", q.method, "uri", q.uri, "from", q.header.Get("From"),
		"to", q.header.Get("To"), "user_agent", q.header.Get("User-Agent")}
	if user := authParam(q.header.Get("Authorization"), "username"); user != "" {
		kv = append(kv, "username", user)
	}
	if strings.HasPrefix(strings.ToLower(q.header.Get("Content-Type")), "application/sdp") {
		kv = append(kv, "sdp", quote(q.body))
	}
	return kv
}

// authParam extracts one parameter from a Digest Authorization header.
func authParam(header, name string) string {
	_, rest, ok := strings.Cut(header, name+`="`)
	if !ok {
		return ""
	}
	value, _, _ := strings.Cut(rest, `"`)
	return value
}

func (q *sipRequest) response(status, extra, server, srcIP string, srcPort int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "SIP/2.0 %s\r\n", status)
	for i, via := range q.header["Via"] {
		if i == 0 && strings.Contains(via, ";rport") && !strings.Contains(via, ";rport=") {
			via = strings.Replace(via, ";rport", fmt.Sprintf(";received=%s;rport=%d", srcIP, srcPort), 1)
		}
		fmt.Fprintf(&b, "Via: %s\r\n", via)
	}
	to := q.header.Get("To")
	if !strings.Contains(to, ";tag=") {
		to += ";tag=as" + strings.ToLower(rand.Text()[:8])
	}
	fmt.Fprintf(&b, "From: %s\r\nTo: %s\r\nCall-ID: %s\r\nCSeq: %s\r\nServer: %s\r\n%sContent-Length: 0\r\n\r\n",
		q.header.Get("From"), to, q.header.Get("Call-Id"), q.header.Get("Cseq"), server, extra)
	return b.String()
}

func (q *sipRequest) forbidden(server, srcIP string, srcPort int) string {
	return q.response("403 Forbidden", "", server, srcIP, srcPort)
}

// answer asks for a login first, to learn the username, and then refuses it.
func (q *sipRequest) answer(host, server, srcIP string, srcPort int) string {
	if (q.method == "REGISTER" || q.method == "INVITE") && q.header.Get("Authorization") == "" {
		return q.response("401 Unauthorized",
			fmt.Sprintf("WWW-Authenticate: Digest algorithm=MD5, realm=\"%s\", nonce=\"%s\"\r\n", host, rand.Text()),
			server, srcIP, srcPort)
	}
	return q.forbidden(server, srcIP, srcPort)
}

func serveSIP(s *session) {
	for {
		req, err := readSIP(s.r)
		if err != nil {
			if err != io.EOF {
				s.event("bad_request", "error", err.Error())
			}
			return
		}
		s.event("request", req.logFields()...)
		if req.method != "ACK" {
			io.WriteString(s.Conn, req.answer(s.srv.host, s.p.banner, s.srcIP, s.srcPort))
		}
	}
}

func serveSIPPacket(srv *server, p *protocol, pc net.PacketConn, addr net.Addr, pkt []byte) {
	ip, port := splitAddr(addr)
	_, dst := splitAddr(pc.LocalAddr())
	kv := []any{"proto", p.name, "transport", "udp", "src_ip", ip, "src_port", port, "dst_port", dst}
	req, err := readSIP(bufio.NewReader(bytes.NewReader(pkt)))
	if err != nil {
		srv.log.Info("bad_request", append(kv, "data", quote(pkt))...)
		return
	}
	srv.log.Info("request", append(kv, req.logFields()...)...)
	if req.method == "ACK" {
		return
	}
	// UDP sources can be forged. Never sending more than was received keeps
	// the honeypot useless for amplification attacks on third parties.
	resp := req.answer(srv.host, p.banner, ip, port)
	if len(resp) > len(pkt) {
		resp = req.forbidden(p.banner, ip, port)
	}
	if len(resp) <= len(pkt) {
		pc.WriteTo([]byte(resp), addr)
	}
}

// serveUDPLog records datagrams and never answers.
func serveUDPLog(srv *server, p *protocol, pc net.PacketConn, addr net.Addr, pkt []byte) {
	ip, port := splitAddr(addr)
	_, dst := splitAddr(pc.LocalAddr())
	srv.log.Info("packet", "proto", p.name, "transport", "udp", "src_ip", ip, "src_port", port,
		"dst_port", dst, "size", len(pkt), "data", quote(pkt))
}
