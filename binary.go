package main

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"time"
)

var errBER = errors.New("malformed BER")

// readBER reads one tag-length-value element. encoding/asn1 is not usable for
// LDAP: it rejects the non-minimal lengths that Windows clients send.
func readBER(r io.Reader) (tag byte, value []byte, err error) {
	var head [2]byte
	if _, err = io.ReadFull(r, head[:]); err != nil {
		return
	}
	n := int(head[1])
	if n&0x80 != 0 {
		size := n & 0x7f
		if size == 0 || size > 4 {
			return 0, nil, errBER
		}
		n = 0
		for range size {
			var b [1]byte
			if _, err = io.ReadFull(r, b[:]); err != nil {
				return
			}
			n = n<<8 | int(b[0])
		}
	}
	if n < 0 || n > 64<<10 {
		return 0, nil, errBER
	}
	value = make([]byte, n)
	_, err = io.ReadFull(r, value)
	return head[0], value, err
}

func ber(tag byte, parts ...[]byte) []byte {
	v := bytes.Join(parts, nil)
	switch {
	case len(v) < 0x80:
		return append([]byte{tag, byte(len(v))}, v...)
	case len(v) < 0x100:
		return append([]byte{tag, 0x81, byte(len(v))}, v...)
	default:
		return append([]byte{tag, 0x82, byte(len(v) >> 8), byte(len(v))}, v...)
	}
}

const (
	ldapSuccess          = 0
	ldapProtocolError    = 2
	ldapAuthNotSupported = 7
	ldapStrongerAuth     = 8
	ldapInappropriate    = 48
	ldapInvalidCreds     = 49
	ldapStartTLS         = "1.3.6.1.4.1.1466.20037"
)

func serveLDAP(s *session) {
	for {
		tag, msg, err := readBER(s.r)
		if err != nil || tag != 0x30 {
			return
		}
		r := bytes.NewReader(msg)
		idTag, id, err := readBER(r)
		if err != nil || idTag != 0x02 {
			return
		}
		op, body, err := readBER(r)
		if err != nil {
			return
		}
		respond := func(tag, code byte, text string) {
			s.Write(ber(0x30, ber(0x02, id),
				ber(tag, ber(0x0a, []byte{code}), ber(0x04), ber(0x04, []byte(text)))))
		}
		b := bytes.NewReader(body)
		switch op {
		case 0x60: // bind
			readBER(b) // protocol version
			_, dn, _ := readBER(b)
			method, cred, err := readBER(b)
			switch {
			case err != nil:
				respond(0x61, ldapProtocolError, "decoding error")
				return
			case method != 0x80:
				_, mech, _ := readBER(bytes.NewReader(cred))
				s.event("auth", "username", string(dn), "method", "sasl "+string(mech))
				respond(0x61, ldapAuthNotSupported, "SASL(-4): no mechanism available: ")
			case len(cred) == 0:
				s.event("auth", "username", string(dn), "method", "anonymous")
				respond(0x61, ldapInappropriate, "anonymous bind disallowed")
			default:
				s.auth(string(dn), string(cred), "method", "simple")
				respond(0x61, ldapInvalidCreds, "")
			}
		case 0x42: // unbind
			return
		case 0x50: // abandon has no response
		case 0x63: // search
			_, base, _ := readBER(b)
			s.event("search", "base", string(base))
			respond(0x65, ldapStrongerAuth, "authentication required")
		case 0x77: // extended
			_, oid, _ := readBER(b)
			if string(oid) == ldapStartTLS && !s.tls {
				respond(0x78, ldapSuccess, "")
				if !s.startTLS() {
					return
				}
				continue
			}
			s.event("command", "command", "extended", "arg", string(oid))
			respond(0x78, ldapProtocolError, "unsupported extended operation")
		case 0x66, 0x68, 0x4a, 0x6c, 0x6e: // modify, add, delete, modifyDN, compare
			s.event("command", "command", "write or compare", "op", int(op&0x1f))
			respond(op&0x1f+0x61, ldapStrongerAuth, "authentication required")
		default:
			return
		}
	}
}

func mysqlPacket(seq byte, payload []byte) []byte {
	n := len(payload)
	return append([]byte{byte(n), byte(n >> 8), byte(n >> 16), seq}, payload...)
}

func serveMySQL(s *session) {
	salt := []byte(rand.Text()[:20])
	const caps = 0xdffff7ff &^ 0x20 // everything 8.0 offers except SSL and compression
	var h bytes.Buffer
	h.WriteByte(10)
	h.WriteString(s.p.banner + "\x00")
	var id [4]byte
	rand.Read(id[:2])
	h.Write(id[:])
	h.Write(salt[:8])
	h.WriteByte(0)
	binary.Write(&h, binary.LittleEndian, uint16(caps&0xffff))
	h.WriteByte(255) // utf8mb4_0900_ai_ci
	h.Write([]byte{2, 0})
	binary.Write(&h, binary.LittleEndian, uint16(caps>>16))
	h.WriteByte(21)
	h.Write(make([]byte, 10))
	h.Write(salt[8:])
	h.WriteByte(0)
	h.WriteString("caching_sha2_password\x00")
	s.Write(mysqlPacket(0, h.Bytes()))

	var head [4]byte
	if _, err := io.ReadFull(s.r, head[:]); err != nil {
		return
	}
	n := int(head[0]) | int(head[1])<<8 | int(head[2])<<16
	if n < 33 || n > 64<<10 {
		s.event("bad_request", "size", n)
		return
	}
	p := make([]byte, n)
	if _, err := io.ReadFull(s.r, p); err != nil {
		return
	}
	user, rest, _ := bytes.Cut(p[32:], []byte{0})
	using := "NO"
	if len(rest) > 0 && rest[0] > 0 {
		using = "YES"
	}
	s.event("auth", "username", string(user), "using_password", using)
	time.Sleep(s.srv.failDelay)
	msg := "Access denied for user '" + string(user) + "'@'" + s.srcIP + "' (using password: " + using + ")"
	s.Write(mysqlPacket(head[3]+1, append([]byte{0xff, 0x15, 0x04}, "#28000"+msg...))) // error 1045
}

func pgError(code, file, line, routine, msg string) []byte {
	body := "SFATAL\x00VFATAL\x00C" + code + "\x00M" + msg +
		"\x00F" + file + "\x00L" + line + "\x00R" + routine + "\x00\x00"
	return append(binary.BigEndian.AppendUint32([]byte{'E'}, uint32(len(body)+4)), body...)
}

func servePostgres(s *session) {
	read := func() ([]byte, bool) {
		var size [4]byte
		if _, err := io.ReadFull(s.r, size[:]); err != nil {
			return nil, false
		}
		n := binary.BigEndian.Uint32(size[:])
		if n < 4 || n > 10000 {
			s.event("bad_request", "size", n)
			return nil, false
		}
		b := make([]byte, n-4)
		_, err := io.ReadFull(s.r, b)
		return b, err == nil
	}
	params := map[string]string{}
	for {
		b, ok := read()
		if !ok || len(b) < 4 {
			return
		}
		switch code := binary.BigEndian.Uint32(b); code {
		case 80877103: // SSLRequest
			if s.tls {
				return
			}
			s.Write([]byte{'S'})
			if !s.startTLS() {
				return
			}
			continue
		case 80877104: // GSSENCRequest
			s.Write([]byte{'N'})
			continue
		case 3 << 16:
		default:
			s.event("bad_request", "code", code)
			return
		}
		f := strings.Split(string(b[4:]), "\x00")
		for i := 0; i+1 < len(f); i += 2 {
			params[f[i]] = f[i+1]
		}
		break
	}
	user := params["user"]
	s.Write([]byte{'R', 0, 0, 0, 8, 0, 0, 0, 3}) // ask for a cleartext password
	if t, err := s.r.ReadByte(); err != nil || t != 'p' {
		s.event("auth", "username", user, "database", params["database"], "method", "none")
		return
	}
	b, ok := read()
	if !ok {
		return
	}
	s.auth(user, strings.TrimRight(string(b), "\x00"), "database", params["database"])
	s.Write(pgError("28P01", "auth.c", "326", "auth_failed",
		`password authentication failed for user "`+user+`"`))
}

func serveVNC(s *session) {
	s.printf("%s\n", s.p.banner)
	version, err := s.readLine()
	if err != nil {
		return
	}
	s.event("request", "client", version)
	old := version == "RFB 003.003"
	if old {
		s.Write([]byte{0, 0, 0, 2}) // VNC authentication
	} else {
		s.Write([]byte{1, 2})
		if t, err := s.r.ReadByte(); err != nil || t != 2 {
			return
		}
	}
	challenge := make([]byte, 16)
	rand.Read(challenge)
	s.Write(challenge)
	response := make([]byte, 16)
	if _, err := io.ReadFull(s.r, response); err != nil {
		return
	}
	// The password is only a DES key here; log both halves for cracking.
	s.auth("", hex.EncodeToString(response), "method", "vnc", "challenge", hex.EncodeToString(challenge))
	s.Write([]byte{0, 0, 0, 1})
	if version == "RFB 003.008" {
		const reason = "Authentication failed"
		s.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(reason))), reason...))
	}
}
