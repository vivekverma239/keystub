// Package dbproxy signs in to a database for a box, so the box never holds
// the database's password, and passes the box's statements on, logging
// each one.
//
// The gateway runs it for a CONNECT to <id>.db.keystub (the token already
// checked): the box's side of the connection speaks the database's own
// protocol with no password (the agent on the box points DATABASE_URL at a
// local port that tunnels here), and this package
//
//   - reads the client's opening (its startup message, handshake reply or
//     first command) and answers any password exchange itself, without one;
//   - connects to the real database with the Target's connection string,
//     over TLS as the string asks, and signs in with its credentials;
//   - then passes bytes both ways, reading only enough of the client's
//     messages to log each statement (Config.Log).
//
// The real credentials never cross to the client: they are only in the
// Target, which the gateway got from the edge for this one connection.
package dbproxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"regexp"
	"time"
	"unicode/utf8"
)

// Protocol is a database's wire protocol.
type Protocol string

const (
	Postgres Protocol = "postgres"
	MySQL    Protocol = "mysql"
	MongoDB  Protocol = "mongodb"
	Redis    Protocol = "redis"
)

// Protocols are the ones Serve speaks.
var Protocols = []Protocol{Postgres, MySQL, MongoDB, Redis}

// DefaultPort is the protocol's usual port.
func DefaultPort(p Protocol) string {
	switch p {
	case Postgres:
		return "5432"
	case MySQL:
		return "3306"
	case MongoDB:
		return "27017"
	case Redis:
		return "6379"
	}
	return ""
}

// Target is the real database, as the edge hands it over for one
// connection. URL holds the password: it is never logged or sent on.
type Target struct {
	Protocol Protocol `json:"protocol"`
	URL      string   `json:"url"`
}

// Statement is one thing the client asked the database to do.
type Statement struct {
	At   time.Time `json:"at"`
	Kind string    `json:"kind"` // "query", "prepare", "command"
	Text string    `json:"text"` // clipped to MaxText bytes
}

// MaxText is how much of a statement is logged.
const MaxText = 8 << 10

// Config is what Serve needs besides the connection and the target.
type Config struct {
	// Dial opens the connection to the database. The gateway's refuses
	// private addresses.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// Log gets every statement, as it is sent. It must not block.
	Log func(Statement)
	// RootCAs verifies the database's certificate; the system's if nil.
	RootCAs *x509.CertPool
	// Now is time.Now if nil.
	Now func() time.Time
}

// ErrProtocol is a client or server that broke its protocol.
var ErrProtocol = errors.New("dbproxy: protocol error")

// Serve speaks for client to the database until either side closes. It
// closes client before it returns.
func Serve(ctx context.Context, client net.Conn, t Target, c Config) error {
	defer client.Close()
	if c.Dial == nil {
		d := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
		c.Dial = d.DialContext
	}
	if c.Log == nil {
		c.Log = func(Statement) {}
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	switch t.Protocol {
	case Postgres:
		return servePostgres(ctx, client, t, c)
	case MySQL:
		return serveMySQL(ctx, client, t, c)
	case MongoDB:
		return serveMongo(ctx, client, t, c)
	case Redis:
		return serveRedis(ctx, client, t, c)
	}
	return fmt.Errorf("dbproxy: unknown protocol %q", t.Protocol)
}

func (c Config) log(kind, text string) {
	c.Log(Statement{At: c.Now().UTC(), Kind: kind, Text: Clip(Redact(text))})
}

// passwords finds a password literal in a statement: PASSWORD '…' (and
// = '…'), IDENTIFIED BY '…' (and WITH plugin BY '…'), and MongoDB's
// "pwd":"…".
var passwords = regexp.MustCompile(`(?i)(\bpassword\s*(?:=\s*)?|\bidentified\s+(?:with\s+\S+\s+)?by\s+|"pwd"\s*:\s*)('(?:[^']|'')*'|"(?:[^"\\]|\\.)*")`)

// Redact replaces password literals with '…', so the statement log never
// holds one. Other literals are kept: the log is for seeing what ran.
func Redact(text string) string {
	return passwords.ReplaceAllString(text, `${1}'…'`)
}

// Clip cuts s to MaxText bytes, on a rune boundary, marking the cut.
func Clip(s string) string {
	if len(s) <= MaxText {
		return s
	}
	cut := MaxText - len("…")
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "…"
}

// tlsMode is how a connection to the database uses TLS, in libpq's terms,
// which the other protocols' options are read into.
type tlsMode int

const (
	tlsDisable    tlsMode = iota // never
	tlsPrefer                    // if the server offers it, unverified
	tlsRequire                   // always, unverified
	tlsVerifyCA                  // always, the chain checked but not the name
	tlsVerifyFull                // always, chain and name checked
)

func (m tlsMode) config(host string, roots *x509.CertPool) *tls.Config {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host, RootCAs: roots}
	switch m {
	case tlsVerifyFull:
	case tlsVerifyCA:
		cfg.InsecureSkipVerify = true
		cfg.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("dbproxy: the database sent no certificate")
			}
			opts := x509.VerifyOptions{Roots: roots, Intermediates: x509.NewCertPool()}
			for _, c := range cs.PeerCertificates[1:] {
				opts.Intermediates.AddCert(c)
			}
			_, err := cs.PeerCertificates[0].Verify(opts)
			return err
		}
	default:
		cfg.InsecureSkipVerify = true
	}
	return cfg
}

// pipe copies both ways until one side is done, then closes both.
func pipe(a, b net.Conn, aReader, bReader interface{ Read([]byte) (int, error) }) {
	done := make(chan struct{}, 2)
	cp := func(dst net.Conn, src interface{ Read([]byte) (int, error) }) {
		buf := make([]byte, 32<<10)
		for {
			n, err := src.Read(buf)
			if n > 0 {
				if _, werr := dst.Write(buf[:n]); werr != nil {
					break
				}
			}
			if err != nil {
				break
			}
		}
		done <- struct{}{}
	}
	go cp(a, bReader)
	go cp(b, aReader)
	<-done
	a.Close()
	b.Close()
	<-done
}
