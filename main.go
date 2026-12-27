// nectarine is a low-interaction honeypot. It impersonates common network
// services, refuses every request, and logs who tried what as JSON lines.
package main

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// protocol describes one fake service. Its name, upper-cased, is the prefix of
// its environment variables: ENABLE_<NAME>, <NAME>_PORT and <NAME>_BANNER.
type protocol struct {
	name   string
	ports  string // default port list
	banner string // default software name and version
	tls    bool   // TLS from the first byte
	tcp    func(*session)
	udp    func(*server, *protocol, net.PacketConn, net.Addr, []byte)
}

// The default banners all match what Ubuntu 24.04 ships, so that a host with
// several services enabled looks consistent.
func protocols() []*protocol {
	const (
		apache  = "Apache/2.4.58 (Ubuntu)"
		exim    = "Exim 4.97 Ubuntu"
		dovecot = "Dovecot (Ubuntu)"
		vsftpd  = "vsFTPd 3.0.5"
		irc     = "InspIRCd-3"
		sip     = "Asterisk PBX 20.6.0~dfsg+~cs6.13.40431414-2build5"
	)
	return []*protocol{
		{name: "http", ports: "80", banner: apache, tcp: serveHTTP},
		{name: "https", ports: "443", banner: apache, tls: true, tcp: serveHTTP},
		{name: "ssh", ports: "22", banner: "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5", tcp: serveSSH},
		{name: "sftp", ports: "2222", banner: "SSH-2.0-mod_sftp/0.9.9", tcp: serveSSH},
		{name: "ftp", ports: "21", banner: vsftpd, tcp: serveFTP},
		{name: "ftps", ports: "990", banner: vsftpd, tls: true, tcp: serveFTP},
		{name: "telnet", ports: "23", banner: "Ubuntu 24.04.1 LTS", tcp: serveTelnet},
		{name: "smtp", ports: "25,587", banner: exim, tcp: serveSMTP},
		{name: "smtps", ports: "465", banner: exim, tls: true, tcp: serveSMTP},
		{name: "pop3", ports: "110", banner: dovecot, tcp: servePOP3},
		{name: "pop3s", ports: "995", banner: dovecot, tls: true, tcp: servePOP3},
		{name: "imap", ports: "143", banner: dovecot, tcp: serveIMAP},
		{name: "imaps", ports: "993", banner: dovecot, tls: true, tcp: serveIMAP},
		{name: "finger", ports: "79", tcp: serveFinger},
		{name: "irc", ports: "6667", banner: irc, tcp: serveIRC},
		{name: "ircs", ports: "6697", banner: irc, tls: true, tcp: serveIRC},
		{name: "ldap", ports: "389", tcp: serveLDAP},
		{name: "ldaps", ports: "636", tls: true, tcp: serveLDAP},
		{name: "sip", ports: "5060", banner: sip, tcp: serveSIP, udp: serveSIPPacket},
		{name: "sips", ports: "5061", banner: sip, tls: true, tcp: serveSIP},
		{name: "rtsp", ports: "554", banner: "GStreamer RTSP server", tcp: serveRTSP},
		{name: "mysql", ports: "3306", banner: "8.0.39-0ubuntu0.24.04.2", tcp: serveMySQL},
		{name: "postgres", ports: "5432", tcp: servePostgres},
		{name: "redis", ports: "6379", tcp: serveRedis},
		{name: "vnc", ports: "5900", banner: "RFB 003.008", tcp: serveVNC},
		{name: "tcplog", ports: "135,139,445,1433,3389", tcp: serveTCPLog},
		{name: "udplog", ports: "69,123,161,1900", udp: serveUDPLog},
	}
}

type server struct {
	host      string
	dataDir   string
	logCreds  bool
	failDelay time.Duration
	timeout   time.Duration
	slots     chan struct{}
	certs     *certStore
	log       *slog.Logger
}

func env(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func serverName() string {
	host, _ := os.Hostname()
	return strings.ToLower(env("SERVER_NAME", host))
}

func envBool(key string, def bool) (bool, error) {
	switch v := strings.ToLower(env(key, "")); v {
	case "":
		return def, nil
	case "1", "true", "yes", "on":
		return true, nil
	case "0", "false", "no", "off":
		return false, nil
	default:
		return false, fmt.Errorf("%s: %q is not a boolean", key, v)
	}
}

func envDuration(key string, def time.Duration) (time.Duration, error) {
	d, err := time.ParseDuration(env(key, def.String()))
	if err != nil || d < 0 {
		return 0, fmt.Errorf("%s: want a duration such as 1s or 2m", key)
	}
	return d, nil
}

func parsePorts(key, list string) ([]int, error) {
	var ports []int
	for _, f := range strings.Split(list, ",") {
		p, err := strconv.Atoi(strings.TrimSpace(f))
		if err != nil || p < 1 || p > 65535 {
			return nil, fmt.Errorf("%s: %q is not a port", key, f)
		}
		ports = append(ports, p)
	}
	return ports, nil
}

func run(log *slog.Logger) error {
	s := &server{dataDir: env("DATA_DIR", "/data"), log: log}
	s.host = serverName()

	var err error
	if s.logCreds, err = envBool("LOG_CREDENTIALS", true); err != nil {
		return err
	}
	if s.failDelay, err = envDuration("FAIL_DELAY", time.Second); err != nil {
		return err
	}
	if s.timeout, err = envDuration("CONN_TIMEOUT", 2*time.Minute); err != nil {
		return err
	}
	maxConns, err := strconv.Atoi(env("MAX_CONNS", "512"))
	if err != nil || maxConns < 1 {
		return fmt.Errorf("MAX_CONNS: want a positive number")
	}
	s.slots = make(chan struct{}, maxConns)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	type service struct {
		p     *protocol
		ports []int
	}
	var enabled []service
	on := map[string]bool{}
	for _, p := range protocols() {
		prefix := strings.ToUpper(p.name)
		ok, err := envBool("ENABLE_"+prefix, false)
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		p.banner = env(prefix+"_BANNER", p.banner)
		if (p.name == "ssh" || p.name == "sftp") && !strings.HasPrefix(p.banner, "SSH-2.0-") {
			return fmt.Errorf("%s_BANNER must start with SSH-2.0-", prefix)
		}
		ports, err := parsePorts(prefix+"_PORT", env(prefix+"_PORT", p.ports))
		if err != nil {
			return err
		}
		enabled = append(enabled, service{p, ports})
		on[p.name] = true
	}
	if len(enabled) == 0 {
		log.Info("idle", "reason", "no protocol enabled; set ENABLE_<PROTOCOL>=true")
		<-ctx.Done()
		return nil
	}

	if s.certs, err = newCertStore(s, on["http"], on["https"]); err != nil {
		return err
	}
	for _, svc := range enabled {
		for _, port := range svc.ports {
			if err := s.listen(svc.p, port); err != nil {
				return fmt.Errorf("%s: %w", svc.p.name, err)
			}
		}
	}
	// Certificates are fetched only now, because ACME challenges are answered
	// by the listeners started above.
	go s.certs.maintain(ctx)

	<-ctx.Done()
	log.Info("shutdown")
	return nil
}

func (s *server) listen(p *protocol, port int) error {
	addr := net.JoinHostPort(os.Getenv("BIND_ADDRESS"), strconv.Itoa(port))
	if p.tcp != nil {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			return err
		}
		s.log.Info("listening", "proto", p.name, "transport", "tcp", "port", port, "banner", p.banner)
		go s.acceptLoop(ln, p)
	}
	if p.udp != nil {
		pc, err := net.ListenPacket("udp", addr)
		if err != nil {
			return err
		}
		s.log.Info("listening", "proto", p.name, "transport", "udp", "port", port, "banner", p.banner)
		go s.packetLoop(pc, p)
	}
	return nil
}

func (s *server) acceptLoop(ln net.Listener, p *protocol) {
	for {
		c, err := ln.Accept()
		if err != nil {
			// Typically out of file descriptors; back off and keep serving.
			s.log.Error("accept_failed", "proto", p.name, "error", err.Error())
			time.Sleep(time.Second)
			continue
		}
		sess := newSession(s, p, c)
		select {
		case s.slots <- struct{}{}:
			go func() {
				defer func() { <-s.slots }()
				sess.serve()
			}()
		default:
			sess.event("connect", "dropped", "MAX_CONNS reached")
			c.Close()
		}
	}
}

func (s *server) packetLoop(pc net.PacketConn, p *protocol) {
	buf := make([]byte, 65535)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			s.log.Error("read_failed", "proto", p.name, "error", err.Error())
			time.Sleep(time.Second)
			continue
		}
		p.udp(s, p, pc, addr, buf[:n])
	}
}

func main() {
	log, flush, err := openLog(os.Stdout)
	if err != nil {
		newLogger(os.Stdout).Error("fatal", "error", err.Error())
		os.Exit(1)
	}
	err = run(log)
	if err != nil {
		log.Error("fatal", "error", err.Error())
	}
	flush()
	if err != nil {
		os.Exit(1)
	}
}
