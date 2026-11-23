// Package smtptest is an in-process SMTP relay for tests: STARTTLS or
// implicit TLS with a self-signed certificate, AUTH PLAIN and LOGIN, and
// the messages it accepted. Only tests import it.
package smtptest

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// Options of the fake relay.
type Options struct {
	Implicit bool   // TLS from the first byte (port 465 style)
	StartTLS bool   // offer STARTTLS
	Mechs    string // AUTH mechanisms offered after TLS, e.g. "PLAIN LOGIN" ("" = no AUTH)
	User     string // accepted credentials
	Pass     string
	// Reject: recipient addresses refused at RCPT TO (550), like a relay
	// that does not serve their domain. TempReject: refused with 451 (try
	// again later, e.g. greylisting) until AcceptAll is called.
	Reject     []string
	TempReject []string
}

// AcceptAll stops the temporary refusals (TempReject).
func (s *Server) AcceptAll() {
	s.mu.Lock()
	s.opt.TempReject = nil
	s.mu.Unlock()
}

// Message is one accepted mail.
type Message struct {
	From     string
	To       []string
	Data     string
	AuthUser string
	TLS      bool
}

// Server is a running fake relay.
type Server struct {
	Addr   string
	CAFile string         // PEM of the relay's self-signed certificate
	Pool   *x509.CertPool // the same, as a pool
	opt    Options
	tls    *tls.Config
	ln     net.Listener

	mu   sync.Mutex
	msgs []Message
	cmds []string
}

// New starts a relay on 127.0.0.1; it stops when the test ends.
func New(t testing.TB, o Options) *Server {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "smtp.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, DNSNames: []string{"localhost"}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	caFile := filepath.Join(t.TempDir(), "relay-ca.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{Addr: ln.Addr().String(), CAFile: caFile, Pool: pool, opt: o, ln: ln,
		tls: &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: k}}, MinVersion: tls.VersionTLS12}}
	go s.serve()
	t.Cleanup(func() { ln.Close() })
	return s
}

// Messages accepted so far.
func (s *Server) Messages() []Message {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Message(nil), s.msgs...)
}

// Commands received so far (verbs only, e.g. "EHLO", "AUTH").
func (s *Server) Commands() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.cmds...)
}

func (s *Server) serve() {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.handle(c)
	}
}

func (s *Server) handle(c net.Conn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(20 * time.Second))
	secure := false
	if s.opt.Implicit {
		tc := tls.Server(c, s.tls)
		if tc.Handshake() != nil {
			return
		}
		c, secure = tc, true
	}
	r := bufio.NewReader(c)
	say := func(lines ...string) { c.Write([]byte(strings.Join(lines, "\r\n") + "\r\n")) }
	read := func() (string, bool) {
		l, err := r.ReadString('\n')
		return strings.TrimRight(l, "\r\n"), err == nil
	}
	b64 := func(v string) string { d, _ := base64.StdEncoding.DecodeString(v); return string(d) }
	say("220 smtp.test ESMTP fake")
	var msg Message
	authed := ""
	for {
		line, ok := read()
		if !ok {
			return
		}
		verb, arg, _ := strings.Cut(line, " ")
		verb = strings.ToUpper(verb)
		s.mu.Lock()
		s.cmds = append(s.cmds, verb)
		s.mu.Unlock()
		switch verb {
		case "EHLO", "HELO":
			ext := []string{"250-smtp.test"}
			if s.opt.StartTLS && !secure {
				ext = append(ext, "250-STARTTLS")
			}
			if s.opt.Mechs != "" && secure {
				ext = append(ext, "250-AUTH "+s.opt.Mechs)
			}
			ext = append(ext, "250 8BITMIME")
			say(ext...)
		case "STARTTLS":
			if !s.opt.StartTLS || secure {
				say("502 not offered")
				continue
			}
			say("220 go ahead")
			tc := tls.Server(c, s.tls)
			if tc.Handshake() != nil {
				return
			}
			c, secure, r = tc, true, bufio.NewReader(tc)
		case "AUTH":
			mech, initial, _ := strings.Cut(arg, " ")
			var user, pass string
			switch strings.ToUpper(mech) {
			case "PLAIN":
				if initial == "" {
					say("334 ")
					initial, _ = read()
				}
				parts := strings.Split(b64(initial), "\x00")
				if len(parts) == 3 {
					user, pass = parts[1], parts[2]
				}
			case "LOGIN":
				say("334 " + base64.StdEncoding.EncodeToString([]byte("Username:")))
				l, _ := read()
				user = b64(l)
				say("334 " + base64.StdEncoding.EncodeToString([]byte("Password:")))
				l, _ = read()
				pass = b64(l)
			default:
				say("504 unrecognized authentication type")
				continue
			}
			if !strings.Contains(" "+s.opt.Mechs+" ", " "+strings.ToUpper(mech)+" ") || user != s.opt.User || pass != s.opt.Pass {
				say("535 5.7.8 authentication credentials invalid")
				continue
			}
			authed = user
			say("235 2.7.0 authentication successful")
		case "MAIL":
			if s.opt.Mechs != "" && authed == "" {
				say("530 5.7.0 authentication required")
				continue
			}
			msg = Message{From: addrArg(arg, "FROM:"), AuthUser: authed, TLS: secure}
			say("250 ok")
		case "RCPT":
			to := addrArg(arg, "TO:")
			if slices.Contains(s.opt.Reject, to) {
				say("550 5.1.1 recipient not served here")
				continue
			}
			s.mu.Lock()
			temp := slices.Contains(s.opt.TempReject, to)
			s.mu.Unlock()
			if temp {
				say("451 4.7.1 greylisted, try again later")
				continue
			}
			msg.To = append(msg.To, to)
			say("250 ok")
		case "DATA":
			say("354 end with .")
			var b strings.Builder
			for {
				l, ok := read()
				if !ok {
					return
				}
				if l == "." {
					break
				}
				b.WriteString(strings.TrimPrefix(l, ".") + "\r\n")
			}
			msg.Data = b.String()
			s.mu.Lock()
			s.msgs = append(s.msgs, msg)
			s.mu.Unlock()
			say("250 queued")
		case "RSET", "NOOP":
			say("250 ok")
		case "QUIT":
			say("221 bye")
			return
		default:
			say("500 unknown command")
		}
	}
}

// addrArg is the address of "FROM:<a> BODY=8BITMIME" / "TO:<a>".
func addrArg(arg, prefix string) string {
	if len(arg) >= len(prefix) && strings.EqualFold(arg[:len(prefix)], prefix) {
		arg = arg[len(prefix):]
	}
	arg, _, _ = strings.Cut(strings.TrimSpace(arg), " ")
	return strings.Trim(arg, "<>")
}
