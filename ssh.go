package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"sync"

	"golang.org/x/crypto/ssh"
)

var (
	hostKeyOnce sync.Once
	hostKey     ssh.Signer
	hostKeyErr  error
)

func (srv *server) sshHostKey() (ssh.Signer, error) {
	hostKeyOnce.Do(func() {
		var b []byte
		b, hostKeyErr = srv.persist("ssh_host_ed25519_key", func(b []byte) bool {
			_, err := ssh.ParsePrivateKey(b)
			return err == nil
		}, func() ([]byte, error) {
			_, key, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				return nil, err
			}
			block, err := ssh.MarshalPrivateKey(key, "")
			if err != nil {
				return nil, err
			}
			return pem.EncodeToMemory(block), nil
		})
		if hostKeyErr == nil {
			hostKey, hostKeyErr = ssh.ParsePrivateKey(b)
		}
	})
	return hostKey, hostKeyErr
}

// serveSSH handles both ssh and sftp, which is a subsystem of SSH. No
// authentication method can succeed, so a client never gets that far.
func serveSSH(s *session) {
	key, err := s.srv.sshHostKey()
	if err != nil {
		s.event("error", "error", err.Error())
		return
	}
	denied := errors.New("permission denied")
	cfg := &ssh.ServerConfig{
		ServerVersion: s.p.banner,
		MaxAuthTries:  6,
		PasswordCallback: func(m ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			s.auth(m.User(), string(pass), "method", "password", "client", string(m.ClientVersion()))
			return nil, denied
		},
		PublicKeyCallback: func(m ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			s.event("auth", "username", m.User(), "method", "publickey",
				"key", ssh.FingerprintSHA256(k), "client", string(m.ClientVersion()))
			return nil, denied
		},
	}
	cfg.AddHostKey(key)
	if c, _, _, err := ssh.NewServerConn(s.Conn, cfg); err != nil {
		s.event("closed", "error", err.Error())
	} else {
		c.Close()
	}
}
