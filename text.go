package main

import (
	"encoding/base64"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

func unbase64(v string) string {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(v))
	if err != nil {
		return v
	}
	return string(b)
}

// saslPlain decodes authzid NUL authcid NUL password.
func saslPlain(v string) (user, pass string) {
	f := strings.Split(unbase64(v), "\x00")
	if len(f) != 3 {
		return unbase64(v), ""
	}
	return f[1], f[2]
}

// saslAsk returns the initial response if the client sent one, or prompts.
func (s *session) saslAsk(initial, prompt string) (string, bool) {
	if initial != "" {
		return initial, true
	}
	s.reply("%s", prompt)
	line, err := s.readLine()
	return line, err == nil && line != "*"
}

func serveFTP(s *session) {
	s.reply("220 (%s)", s.p.banner)
	user := ""
	for {
		verb, arg, err := s.command()
		if err != nil {
			return
		}
		switch verb {
		case "USER":
			user = arg
			s.reply("331 Please specify the password.")
		case "PASS":
			if user == "" {
				s.reply("503 Login with USER first.")
				continue
			}
			s.auth(user, arg)
			user = ""
			s.reply("530 Login incorrect.")
		case "AUTH":
			if s.tls || (!strings.EqualFold(arg, "TLS") && !strings.EqualFold(arg, "SSL")) {
				s.reply("504 Unknown AUTH type.")
				continue
			}
			s.reply("234 Proceed with negotiation.")
			if !s.startTLS() {
				return
			}
		case "PBSZ":
			s.reply("200 PBSZ set to 0.")
		case "PROT":
			s.reply("200 PROT now Private.")
		case "FEAT":
			s.printf("211-Features:\r\n AUTH TLS\r\n EPRT\r\n EPSV\r\n MDTM\r\n PASV\r\n PBSZ\r\n PROT\r\n REST STREAM\r\n SIZE\r\n TVFS\r\n UTF8\r\n211 End\r\n")
		case "QUIT":
			s.reply("221 Goodbye.")
			return
		default:
			s.event("command", "command", verb, "arg", arg)
			s.reply("530 Please login with USER and PASS.")
		}
	}
}

func serveSMTP(s *session) {
	s.reply("220 %s ESMTP %s %s", s.srv.host, s.p.banner, time.Now().Format(time.RFC1123Z))
	from := ""
	for {
		verb, arg, err := s.command()
		if err != nil {
			return
		}
		switch verb {
		case "HELO":
			s.reply("250 %s Hello %s [%s]", s.srv.host, arg, s.srcIP)
		case "EHLO":
			s.printf("250-%s Hello %s [%s]\r\n250-SIZE 52428800\r\n250-8BITMIME\r\n250-PIPELINING\r\n250-AUTH PLAIN LOGIN\r\n",
				s.srv.host, arg, s.srcIP)
			if !s.tls {
				s.reply("250-STARTTLS")
			}
			s.reply("250 HELP")
		case "STARTTLS":
			if s.tls {
				s.reply("503 STARTTLS command used when not advertised")
				continue
			}
			s.reply("220 TLS go ahead")
			if !s.startTLS() {
				return
			}
		case "AUTH":
			mech, initial, _ := strings.Cut(arg, " ")
			var user, pass string
			switch strings.ToUpper(mech) {
			case "PLAIN":
				v, ok := s.saslAsk(initial, "334 ")
				if !ok {
					s.reply("501 Authentication cancelled")
					continue
				}
				user, pass = saslPlain(v)
			case "LOGIN":
				u, ok := s.saslAsk(initial, "334 VXNlcm5hbWU6")
				p := ""
				if ok {
					p, ok = s.saslAsk("", "334 UGFzc3dvcmQ6")
				}
				if !ok {
					s.reply("501 Authentication cancelled")
					continue
				}
				user, pass = unbase64(u), unbase64(p)
			default:
				s.reply("504 %s authentication mechanism not supported", mech)
				continue
			}
			s.auth(user, pass, "method", strings.ToUpper(mech))
			s.reply("535 Incorrect authentication data")
		case "MAIL":
			from = arg
			s.reply("250 OK")
		case "RCPT":
			if from == "" {
				s.reply("503 sender not yet given")
				continue
			}
			s.event("relay", "mail", from, "rcpt", arg)
			s.reply("550 relay not permitted")
		case "DATA":
			s.reply("503 valid RCPT command must precede DATA")
		case "VRFY", "EXPN":
			s.event("command", "command", verb, "arg", arg)
			s.reply("550 Administrative prohibition")
		case "RSET":
			from = ""
			s.reply("250 Reset OK")
		case "NOOP":
			s.reply("250 OK")
		case "QUIT":
			s.reply("221 %s closing connection", s.srv.host)
			return
		default:
			s.event("command", "command", verb, "arg", arg)
			s.reply("500 unrecognized command")
		}
	}
}

func servePOP3(s *session) {
	s.reply("+OK %s ready.", s.p.banner)
	user := ""
	for {
		verb, arg, err := s.command()
		if err != nil {
			return
		}
		switch verb {
		case "CAPA":
			s.printf("+OK\r\nCAPA\r\nTOP\r\nUIDL\r\nRESP-CODES\r\nPIPELINING\r\nAUTH-RESP-CODE\r\n")
			if !s.tls {
				s.reply("STLS")
			}
			s.printf("USER\r\nSASL PLAIN\r\n.\r\n")
		case "STLS":
			if s.tls {
				s.reply("-ERR TLS is already active.")
				continue
			}
			s.reply("+OK Begin TLS negotiation now.")
			if !s.startTLS() {
				return
			}
		case "USER":
			user = arg
			s.reply("+OK")
		case "PASS":
			if user == "" {
				s.reply("-ERR No username given.")
				continue
			}
			s.auth(user, arg)
			s.reply("-ERR [AUTH] Authentication failed.")
		case "AUTH":
			mech, initial, _ := strings.Cut(arg, " ")
			if !strings.EqualFold(mech, "PLAIN") {
				s.reply("-ERR Unsupported authentication mechanism.")
				continue
			}
			v, ok := s.saslAsk(initial, "+ ")
			if !ok {
				s.reply("-ERR Authentication aborted by client.")
				continue
			}
			u, p := saslPlain(v)
			s.auth(u, p)
			s.reply("-ERR [AUTH] Authentication failed.")
		case "QUIT":
			s.reply("+OK Logging out")
			return
		default:
			s.event("command", "command", verb, "arg", arg)
			s.reply("-ERR Unknown command.")
		}
	}
}

// imapLine reads a command, resolving {n} literals into quoted strings.
func (s *session) imapLine() (string, error) {
	var full strings.Builder
	for {
		line, err := s.readLine()
		if err != nil {
			return "", err
		}
		open := strings.LastIndexByte(line, '{')
		if open < 0 || !strings.HasSuffix(line, "}") {
			full.WriteString(line)
			return full.String(), nil
		}
		size := line[open+1 : len(line)-1]
		n, err := strconv.Atoi(strings.TrimSuffix(size, "+"))
		if err != nil || n < 0 || n > maxLine || full.Len() > maxLine {
			return "", errLineTooLong
		}
		if !strings.HasSuffix(size, "+") {
			s.reply("+ OK")
		}
		literal := make([]byte, n)
		if _, err := io.ReadFull(s.r, literal); err != nil {
			return "", err
		}
		full.WriteString(line[:open] + imapQuote(string(literal)))
	}
}

func imapQuote(v string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(v) + `"`
}

// imapWords splits on spaces, honouring quoted strings.
func imapWords(line string) []string {
	var words []string
	var w strings.Builder
	quoted, started := false, false
	for i := 0; i < len(line); i++ {
		switch c := line[i]; {
		case quoted && c == '\\' && i+1 < len(line):
			i++
			w.WriteByte(line[i])
		case c == '"':
			quoted, started = !quoted, true
		case c == ' ' && !quoted:
			if started {
				words = append(words, w.String())
				w.Reset()
				started = false
			}
		default:
			w.WriteByte(c)
			started = true
		}
	}
	if started {
		words = append(words, w.String())
	}
	return words
}

func serveIMAP(s *session) {
	caps := func() string {
		c := "IMAP4rev1 SASL-IR LOGIN-REFERRALS ID ENABLE IDLE LITERAL+ "
		if !s.tls {
			c += "STARTTLS "
		}
		return c + "AUTH=PLAIN"
	}
	s.reply("* OK [CAPABILITY %s] %s ready.", caps(), s.p.banner)
	for {
		line, err := s.imapLine()
		if err != nil {
			return
		}
		f := imapWords(line)
		if len(f) < 2 {
			s.reply("* BAD Error in IMAP command received by server.")
			continue
		}
		tag, verb, args := f[0], strings.ToUpper(f[1]), f[2:]
		const failed = "%s NO [AUTHENTICATIONFAILED] Authentication failed."
		switch {
		case verb == "CAPABILITY":
			s.printf("* CAPABILITY %s\r\n%s OK Pre-login capabilities listed, post-login capabilities have more.\r\n", caps(), tag)
		case verb == "NOOP":
			s.reply("%s OK NOOP completed.", tag)
		case verb == "ID":
			s.event("command", "command", verb, "arg", strings.Join(args, " "))
			s.printf("* ID (\"name\" \"Dovecot\")\r\n%s OK ID completed.\r\n", tag)
		case verb == "STARTTLS" && !s.tls:
			s.reply("%s OK Begin TLS negotiation now.", tag)
			if !s.startTLS() {
				return
			}
		case verb == "LOGIN" && len(args) == 2:
			s.auth(args[0], args[1])
			s.reply(failed, tag)
		case verb == "AUTHENTICATE" && len(args) > 0 && strings.EqualFold(args[0], "PLAIN"):
			initial := ""
			if len(args) > 1 {
				initial = args[1]
			}
			v, ok := s.saslAsk(initial, "+ ")
			if !ok {
				s.reply("%s BAD Authentication aborted by client.", tag)
				continue
			}
			user, pass := saslPlain(v)
			s.auth(user, pass)
			s.reply(failed, tag)
		case verb == "LOGOUT":
			s.printf("* BYE Logging out\r\n%s OK Logout completed.\r\n", tag)
			return
		default:
			s.event("command", "command", verb)
			s.reply("%s BAD Error in IMAP command received by server.", tag)
		}
	}
}

func serveFinger(s *session) {
	line, err := s.readLine()
	if err != nil {
		return
	}
	user := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "/W"))
	s.event("request", "user", user)
	switch {
	case user == "":
		s.reply("No one logged on.")
	case strings.Contains(user, "@"):
		s.reply("fingerd: forwarding not allowed")
	default:
		s.reply("finger: %s: no such user.", user)
	}
}

func serveIRC(s *session) {
	s.reply(":%s NOTICE * :*** Looking up your hostname...", s.srv.host)
	s.reply(":%s NOTICE * :*** Could not resolve your hostname: Domain not found; using your IP address (%s) instead.", s.srv.host, s.srcIP)
	nick, user, pass := "", "", ""
	for nick == "" || user == "" {
		verb, arg, err := s.command()
		if err != nil {
			return
		}
		switch verb {
		case "":
		case "PASS":
			pass = strings.TrimPrefix(arg, ":")
		case "NICK":
			nick = strings.TrimPrefix(arg, ":")
		case "USER":
			user, _, _ = strings.Cut(arg, " ")
		case "CAP":
			if strings.HasPrefix(strings.ToUpper(arg), "LS") {
				s.reply(":%s CAP * LS :", s.srv.host)
			}
		case "PING":
			s.reply(":%s PONG %s :%s", s.srv.host, s.srv.host, strings.TrimPrefix(arg, ":"))
		case "VERSION":
			s.reply(":%s 351 * %s. %s :", s.srv.host, s.p.banner, s.srv.host)
		case "QUIT":
			s.reply("ERROR :Closing link: (unknown@%s) [Client exited]", s.srcIP)
			return
		default:
			s.event("command", "command", verb, "arg", arg)
			s.reply(":%s 451 * %s :You have not registered.", s.srv.host, verb)
		}
	}
	s.auth(user, pass, "nick", nick)
	s.reply(":%s 464 %s :Password incorrect", s.srv.host, nick)
	s.reply("ERROR :Closing link: (%s@%s) [Access denied by configuration]", user, s.srcIP)
}

// telnetLine reads one line, skipping telnet option negotiation. The server
// said it would echo, so it does, except for passwords.
func (s *session) telnetLine(echo bool) (string, error) {
	var line []byte
	for len(line) < maxLine {
		b, err := s.r.ReadByte()
		if err != nil {
			return "", err
		}
		switch b {
		case 255: // IAC
			cmd, err := s.r.ReadByte()
			if err != nil {
				return "", err
			}
			switch {
			case cmd >= 251 && cmd <= 254: // WILL, WONT, DO, DONT
				if _, err := s.r.ReadByte(); err != nil {
					return "", err
				}
			case cmd == 250: // subnegotiation, up to IAC SE
				for prev := byte(0); ; {
					c, err := s.r.ReadByte()
					if err != nil {
						return "", err
					}
					if prev == 255 && c == 240 {
						break
					}
					prev = c
				}
			}
		case '\r', '\n':
			if b == '\r' && s.r.Buffered() > 0 {
				if next, _ := s.r.Peek(1); next[0] == '\n' || next[0] == 0 {
					s.r.Discard(1)
				}
			}
			s.printf("\r\n")
			return string(line), nil
		case 0:
		case 8, 127:
			if len(line) > 0 {
				line = line[:len(line)-1]
				if echo {
					s.printf("\b \b")
				}
			}
		default:
			line = append(line, b)
			if echo {
				s.Write([]byte{b})
			}
		}
	}
	return "", errLineTooLong
}

func serveTelnet(s *session) {
	s.Write([]byte{255, 251, 1, 255, 251, 3}) // WILL ECHO, WILL SUPPRESS-GO-AHEAD
	host, _, _ := strings.Cut(s.srv.host, ".")
	s.printf("%s\r\n", s.p.banner)
	for range 3 {
		s.printf("%s login: ", host)
		user, err := s.telnetLine(true)
		if err != nil {
			return
		}
		s.printf("Password: ")
		pass, err := s.telnetLine(false)
		if err != nil {
			return
		}
		s.auth(user, pass)
		s.printf("\r\nLogin incorrect\r\n")
	}
}

func serveRedis(s *session) {
	for {
		args, err := s.redisCommand()
		if err != nil {
			if err != io.EOF {
				s.reply("-ERR Protocol error")
			}
			return
		}
		if len(args) == 0 {
			continue
		}
		switch verb := strings.ToUpper(args[0]); {
		case verb == "AUTH" && (len(args) == 2 || len(args) == 3):
			user := "default"
			if len(args) == 3 {
				user = args[1]
			}
			s.auth(user, args[len(args)-1])
			s.reply("-WRONGPASS invalid username-password pair or user is disabled.")
		case verb == "QUIT":
			s.reply("+OK")
			return
		default:
			s.event("command", "command", quote([]byte(strings.Join(args, " "))))
			s.reply("-NOAUTH Authentication required.")
		}
	}
}

// redisCommand reads an inline command or a RESP array of bulk strings.
func (s *session) redisCommand() ([]string, error) {
	line, err := s.readLine()
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(line, "*") {
		return strings.Fields(line), nil
	}
	count, err := strconv.Atoi(line[1:])
	if err != nil || count > 1024 {
		return nil, fmt.Errorf("bad array length")
	}
	var args []string
	for range count {
		line, err := s.readLine()
		if err != nil {
			return nil, err
		}
		n, err := strconv.Atoi(strings.TrimPrefix(line, "$"))
		if err != nil || n < 0 || n > maxInput {
			return nil, fmt.Errorf("bad string length")
		}
		b := make([]byte, n+2)
		if _, err := io.ReadFull(s.r, b); err != nil {
			return nil, err
		}
		args = append(args, string(b[:n]))
	}
	return args, nil
}

// serveTCPLog records whatever arrives first and hangs up without answering.
func serveTCPLog(s *session) {
	s.SetReadDeadline(time.Now().Add(min(10*time.Second, s.srv.timeout)))
	b := make([]byte, maxLog)
	n, _ := s.r.Read(b)
	s.event("data", "size", n, "data", quote(b[:n]))
}
