package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
)

// certStore holds the certificate shared by every TLS-capable protocol.
type certStore struct {
	srv     *server
	mode    string
	current atomic.Pointer[tls.Certificate]
	manager *autocert.Manager
	http01  http.Handler
}

func newCertStore(srv *server, httpOn, httpsOn bool) (*certStore, error) {
	c := &certStore{srv: srv, mode: strings.ToLower(env("TLS_MODE", "selfsigned"))}
	switch c.mode {
	case "file":
		cert, err := c.load()
		if err != nil {
			return nil, fmt.Errorf("TLS_MODE=file: %w", err)
		}
		c.current.Store(cert)
		return c, nil
	case "selfsigned":
	case "letsencrypt":
		if os.Getenv("SERVER_NAME") == "" || !strings.Contains(srv.host, ".") {
			return nil, errors.New("TLS_MODE=letsencrypt needs SERVER_NAME set to a public hostname")
		}
		if !httpOn && !httpsOn {
			return nil, errors.New("TLS_MODE=letsencrypt needs ENABLE_HTTP or ENABLE_HTTPS to answer the challenge")
		}
		client, err := acmeClient()
		if err != nil {
			return nil, err
		}
		c.manager = &autocert.Manager{
			Prompt:     autocert.AcceptTOS,
			Cache:      autocert.DirCache(filepath.Join(srv.dataDir, "acme")),
			HostPolicy: autocert.HostWhitelist(srv.host),
			Email:      env("LETSENCRYPT_EMAIL", ""),
			Client:     client,
		}
		if httpOn {
			c.http01 = c.manager.HTTPHandler(nil)
		}
	default:
		return nil, fmt.Errorf("TLS_MODE: %q is not selfsigned, letsencrypt or file", c.mode)
	}
	// Self-signed also covers the time until Let's Encrypt has answered.
	cert, err := srv.selfSigned()
	if err != nil {
		return nil, err
	}
	c.current.Store(cert)
	return c, nil
}

func acmeClient() (*acme.Client, error) {
	client := &acme.Client{DirectoryURL: env("ACME_DIRECTORY", autocert.DefaultACMEDirectory)}
	if file := env("ACME_CA_FILE", ""); file != "" {
		pool, err := loadCA(file)
		if err != nil {
			return nil, fmt.Errorf("ACME_CA_FILE: %w", err)
		}
		client.HTTPClient = &http.Client{Transport: &http.Transport{
			Proxy:           http.ProxyFromEnvironment,
			TLSClientConfig: &tls.Config{RootCAs: pool},
		}}
	}
	return client, nil
}

func (c *certStore) config(https bool) *tls.Config {
	cfg := &tls.Config{GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if c.manager != nil && len(hello.SupportedProtos) == 1 && hello.SupportedProtos[0] == acme.ALPNProto {
			return c.manager.GetCertificate(hello)
		}
		return c.current.Load(), nil
	}}
	if https {
		cfg.NextProtos = []string{"http/1.1"}
		if c.manager != nil {
			cfg.NextProtos = append(cfg.NextProtos, acme.ALPNProto)
		}
	}
	return cfg
}

// load returns the certificate from the configured external source. Only
// maintain calls it for Let's Encrypt, never a visitor's handshake, so a port
// scan cannot use up the Let's Encrypt rate limit.
func (c *certStore) load() (*tls.Certificate, error) {
	if c.mode == "file" {
		cert, err := tls.LoadX509KeyPair(env("TLS_CERT_FILE", ""), env("TLS_KEY_FILE", ""))
		return &cert, err
	}
	return c.manager.GetCertificate(&tls.ClientHelloInfo{
		ServerName:       c.srv.host,
		CipherSuites:     []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256},
		SignatureSchemes: []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256},
		SupportedCurves:  []tls.CurveID{tls.CurveP256},
	})
}

func (c *certStore) maintain(ctx context.Context) {
	if c.mode == "selfsigned" {
		return
	}
	for {
		wait := 12 * time.Hour
		if cert, err := c.load(); err != nil {
			c.srv.log.Error("certificate_failed", "mode", c.mode, "error", err.Error())
			wait = time.Hour
		} else {
			c.current.Store(cert)
			expires := ""
			if cert.Leaf != nil {
				expires = cert.Leaf.NotAfter.Format(time.RFC3339)
			}
			c.srv.log.Info("certificate", "mode", c.mode, "host", c.srv.host, "expires", expires)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// persist returns the named file from the data directory, creating it first if
// it is missing or no longer valid. An unwritable directory is not fatal, but
// the identity then changes on every restart, which can give the honeypot away.
func (srv *server) persist(name string, valid func([]byte) bool, create func() ([]byte, error)) ([]byte, error) {
	path := filepath.Join(srv.dataDir, name)
	if b, err := os.ReadFile(path); err == nil && valid(b) {
		return b, nil
	}
	b, err := create()
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		srv.log.Warn("not_persisted", "file", path, "error", err.Error())
	}
	return b, nil
}

func (srv *server) selfSigned() (*tls.Certificate, error) {
	b, err := srv.persist("selfsigned.pem", func(b []byte) bool {
		cert, err := tls.X509KeyPair(b, b)
		return err == nil && cert.Leaf.VerifyHostname(srv.host) == nil && time.Now().Before(cert.Leaf.NotAfter)
	}, func() ([]byte, error) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
		if err != nil {
			return nil, err
		}
		tmpl := &x509.Certificate{
			SerialNumber: serial,
			Subject:      pkix.Name{CommonName: srv.host},
			DNSNames:     []string{srv.host},
			NotBefore:    time.Now().Add(-24 * time.Hour),
			NotAfter:     time.Now().AddDate(10, 0, 0),
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			return nil, err
		}
		keyDER, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return nil, err
		}
		return append(
			pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
			pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})...), nil
	})
	if err != nil {
		return nil, err
	}
	cert, err := tls.X509KeyPair(b, b)
	return &cert, err
}
