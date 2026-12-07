package dbproxy

import (
	"bufio"
	"context"
	"crypto/md5"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"slices"
	"strings"
	"time"
)

// Postgres: https://www.postgresql.org/docs/current/protocol-flow.html

const (
	pgProtocol3     = 196608   // 3.0
	pgSSLRequest    = 80877103 // 1234.5679
	pgGSSENCRequest = 80877104 // 1234.5680
	pgCancel        = 80877102 // 1234.5678
	// pgMaxStartup bounds a startup message, as the server does.
	pgMaxStartup = 10000
	// pgMaxLogged is the largest query message read whole to log it;
	// bigger ones pass through unlogged but for a note.
	pgMaxLogged = 16 << 20
)

// pgTarget is a parsed postgres:// connection string.
type pgTarget struct {
	host, port, user, password, database string
	tls                                  tlsMode
	direct                               bool // sslnegotiation=direct: TLS first, no SSLRequest
	options                              string
}

// parsePostgresURL reads a libpq URI. A list of hosts takes the first.
func parsePostgresURL(raw string) (pgTarget, error) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") {
		return pgTarget{}, errors.New("dbproxy: not a postgres:// connection string")
	}
	t := pgTarget{port: "5432", tls: tlsPrefer}
	hostport, _, _ := strings.Cut(u.Host, ",")
	if h, p, err := net.SplitHostPort(hostport); err == nil {
		t.host, t.port = h, p
	} else {
		t.host = strings.Trim(hostport, "[]")
	}
	q := u.Query()
	if h := q.Get("host"); t.host == "" && h != "" && !strings.HasPrefix(h, "/") {
		t.host = h
	}
	if p := q.Get("port"); p != "" {
		t.port = p
	}
	if t.host == "" {
		return pgTarget{}, errors.New("dbproxy: the connection string has no host (a Unix socket can't be reached)")
	}
	if u.User != nil {
		t.user = u.User.Username()
		t.password, _ = u.User.Password()
	}
	if v := q.Get("user"); v != "" {
		t.user = v
	}
	if v := q.Get("password"); v != "" {
		t.password = v
	}
	t.database = strings.TrimPrefix(u.Path, "/")
	if v := q.Get("dbname"); v != "" {
		t.database = v
	}
	if t.user == "" {
		return pgTarget{}, errors.New("dbproxy: the connection string has no user")
	}
	switch q.Get("sslmode") {
	case "disable":
		t.tls = tlsDisable
	case "", "allow", "prefer":
		t.tls = tlsPrefer
	case "require":
		t.tls = tlsRequire
	case "verify-ca":
		t.tls = tlsVerifyCA
	case "verify-full":
		t.tls = tlsVerifyFull
	default:
		return pgTarget{}, fmt.Errorf("dbproxy: sslmode %q isn't one Keystub knows", q.Get("sslmode"))
	}
	t.direct = q.Get("sslnegotiation") == "direct"
	if t.direct && t.tls == tlsDisable {
		return pgTarget{}, errors.New("dbproxy: sslnegotiation=direct needs TLS")
	}
	t.options = q.Get("options")
	return t, nil
}

func servePostgres(ctx context.Context, client net.Conn, t Target, c Config) error {
	pt, err := parsePostgresURL(t.URL)
	if err != nil {
		return err
	}
	cr := bufio.NewReader(client)
	_ = client.SetDeadline(time.Now().Add(30 * time.Second))

	// The client's opening: answer SSL and GSS requests no (the tunnel is
	// already encrypted), pass a cancel request on, read the startup.
	var params [][2]string
	for {
		code, body, err := pgReadStartup(cr)
		if err != nil {
			return err
		}
		switch code {
		case pgSSLRequest, pgGSSENCRequest:
			if _, err := client.Write([]byte{'N'}); err != nil {
				return err
			}
			continue
		case pgCancel:
			return pgForwardCancel(ctx, pt, body, c)
		case pgProtocol3:
			params, err = pgParams(body)
			if err != nil {
				pgFatal(client, "08P01", "keystub: the startup message isn't valid")
				return err
			}
		default:
			pgFatal(client, "0A000", fmt.Sprintf("keystub: unsupported frontend protocol %d.%d: Keystub speaks protocol 3.0 only", code>>16, code&0xffff))
			return ErrProtocol
		}
		break
	}
	for _, kv := range params {
		if kv[0] == "replication" && kv[1] != "false" && kv[1] != "off" && kv[1] != "0" {
			pgFatal(client, "42501", "keystub: replication connections aren't passed through")
			return errors.New("dbproxy: replication refused")
		}
	}

	up, ur, err := pgConnect(ctx, pt, params, c)
	if err != nil {
		var se *pgServerError
		if errors.As(err, &se) {
			_, _ = client.Write(se.raw) // the database's own refusal, as it sent it
		} else {
			pgFatal(client, "08006", "keystub: couldn't sign in to the database: "+err.Error())
		}
		return err
	}
	defer up.Close()
	_ = client.SetDeadline(time.Time{})

	// Signed in: tell the client so, with no password asked of it. The
	// server's parameter statuses, key data and ReadyForQuery follow.
	if _, err := client.Write([]byte{'R', 0, 0, 0, 8, 0, 0, 0, 0}); err != nil {
		return err
	}
	done := make(chan struct{}, 2)
	go func() {
		_ = pgRelayClient(cr, up, c)
		up.Close()
		client.Close()
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(client, ur)
		up.Close()
		client.Close()
		done <- struct{}{}
	}()
	<-done
	<-done
	return nil
}

// pgConnect opens the database connection and signs in. It returns the
// connection and a reader positioned just after AuthenticationOk.
func pgConnect(ctx context.Context, pt pgTarget, params [][2]string, c Config) (net.Conn, *bufio.Reader, error) {
	conn, err := pgDial(ctx, pt, c)
	if err != nil {
		return nil, nil, err
	}
	ok := false
	defer func() {
		if !ok {
			conn.Close()
		}
	}()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))

	// The startup message: the real user and database, and the client's
	// other parameters (application_name, client_encoding, …).
	body := binary.BigEndian.AppendUint32(nil, pgProtocol3)
	add := func(k, v string) { body = append(append(append(append(body, k...), 0), v...), 0) }
	add("user", pt.user)
	database := pt.database
	if database == "" {
		// The connection string names none: the one the client asked for.
		for _, kv := range params {
			if kv[0] == "database" {
				database = kv[1]
			}
		}
	}
	if database != "" {
		add("database", database)
	}
	options := pt.options
	for _, kv := range params {
		switch {
		case kv[0] == "user", kv[0] == "database", kv[0] == "replication":
		case strings.HasPrefix(kv[0], "_pq_."):
			// Protocol extensions the client asked for: Keystub's own
			// connection doesn't take part in them.
		case kv[0] == "options":
			options = strings.TrimSpace(options + " " + kv[1])
		default:
			add(kv[0], kv[1])
		}
	}
	if options != "" {
		add("options", options)
	}
	body = append(body, 0)
	if _, err := conn.Write(pgFrame(0, body)); err != nil {
		return nil, nil, err
	}

	r := bufio.NewReader(conn)
	var sc *scram
	for {
		typ, msg, raw, err := pgReadMsg(r, 1<<20)
		if err != nil {
			return nil, nil, err
		}
		switch typ {
		case 'E':
			return nil, nil, &pgServerError{raw: raw, msg: pgErrorText(msg)}
		case 'N':
			continue // a notice before sign-in
		case 'v':
			// NegotiateProtocolVersion: the server doesn't know a minor
			// version or _pq_ option; 3.0 with none is what we sent.
			continue
		case 'R':
		default:
			return nil, nil, fmt.Errorf("%w: unexpected message %q during sign-in", ErrProtocol, typ)
		}
		if len(msg) < 4 {
			return nil, nil, ErrProtocol
		}
		switch code := binary.BigEndian.Uint32(msg); code {
		case 0: // AuthenticationOk
			_ = conn.SetDeadline(time.Time{})
			ok = true
			return conn, r, nil
		case 3: // cleartext
			// Only to a server whose certificate was checked: without that,
			// anyone on the path could pose as the database and read it.
			if !isTLS(conn) || (pt.tls != tlsVerifyCA && pt.tls != tlsVerifyFull) {
				return nil, nil, errClearText
			}
			err = pgSend(conn, 'p', append([]byte(pt.password), 0))
		case 5: // MD5
			if len(msg) < 8 {
				return nil, nil, ErrProtocol
			}
			inner := md5.Sum([]byte(pt.password + pt.user))
			outer := md5.Sum(append([]byte(hex.EncodeToString(inner[:])), msg[4:8]...))
			err = pgSend(conn, 'p', append([]byte("md5"+hex.EncodeToString(outer[:])), 0))
		case 10: // SASL: the mechanisms offered
			if !slices.Contains(pgCStrings(msg[4:]), "SCRAM-SHA-256") {
				return nil, nil, errors.New("the database offers no SASL mechanism Keystub speaks (SCRAM-SHA-256)")
			}
			sc = newSCRAM("SHA-256", "", pt.password)
			first := sc.first()
			b := append([]byte("SCRAM-SHA-256"), 0)
			b = binary.BigEndian.AppendUint32(b, uint32(len(first)))
			err = pgSend(conn, 'p', append(b, first...))
		case 11: // SASLContinue
			if sc == nil {
				return nil, nil, ErrProtocol
			}
			var final []byte
			if final, err = sc.final(msg[4:]); err == nil {
				err = pgSend(conn, 'p', final)
			}
		case 12: // SASLFinal
			if sc == nil {
				return nil, nil, ErrProtocol
			}
			err = sc.verify(msg[4:])
		default:
			return nil, nil, fmt.Errorf("the database asks for a sign-in method Keystub doesn't speak (%d)", code)
		}
		if err != nil {
			return nil, nil, err
		}
	}
}

var errClearText = errors.New("the database asks for the password in clear text; use sslmode=verify-full so Keystub can check it's the real server")

func pgDial(ctx context.Context, pt pgTarget, c Config) (net.Conn, error) {
	conn, err := c.Dial(ctx, "tcp", net.JoinHostPort(pt.host, pt.port))
	if err != nil {
		return nil, err
	}
	if pt.tls == tlsDisable {
		return conn, nil
	}
	cfg := pt.tls.config(pt.host, c.RootCAs)
	if pt.direct {
		cfg.NextProtos = []string{"postgresql"}
		return tlsHandshake(ctx, conn, cfg)
	}
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	req := binary.BigEndian.AppendUint32([]byte{0, 0, 0, 8}, pgSSLRequest)
	if _, err := conn.Write(req); err != nil {
		conn.Close()
		return nil, err
	}
	var b [1]byte
	if _, err := io.ReadFull(conn, b[:]); err != nil {
		conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	switch {
	case b[0] == 'S':
		return tlsHandshake(ctx, conn, cfg)
	case b[0] == 'N' && pt.tls == tlsPrefer:
		return conn, nil
	case b[0] == 'N':
		conn.Close()
		return nil, errors.New("the database doesn't offer TLS, which the connection string requires")
	}
	conn.Close()
	return nil, ErrProtocol
}

func tlsHandshake(ctx context.Context, conn net.Conn, cfg *tls.Config) (net.Conn, error) {
	tc := tls.Client(conn, cfg)
	hctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if err := tc.HandshakeContext(hctx); err != nil {
		conn.Close()
		return nil, fmt.Errorf("TLS with the database: %w", err)
	}
	return tc, nil
}

func isTLS(c net.Conn) bool {
	_, ok := c.(*tls.Conn)
	return ok
}

// pgForwardCancel passes a cancel request on to the database: its process
// ID and secret key are the database's own, which the client got from it.
func pgForwardCancel(ctx context.Context, pt pgTarget, body []byte, c Config) error {
	if len(body) != 12 {
		return ErrProtocol
	}
	conn, err := pgDial(ctx, pt, c)
	if err != nil {
		return err
	}
	defer conn.Close()
	_, err = conn.Write(pgFrame(0, body))
	return err
}

// pgRelayClient passes the client's messages to the database, logging
// simple queries and the statements of Parse messages.
func pgRelayClient(r *bufio.Reader, up net.Conn, c Config) error {
	var hdr [5]byte
	for {
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return err
		}
		n := int(binary.BigEndian.Uint32(hdr[1:]))
		if n < 4 {
			return ErrProtocol
		}
		size := n - 4
		typ := hdr[0]
		if (typ == 'Q' || typ == 'P') && size <= pgMaxLogged {
			body := make([]byte, size)
			if _, err := io.ReadFull(r, body); err != nil {
				return err
			}
			if typ == 'Q' {
				c.log("query", pgCString(body))
			} else if _, rest, ok := pgCut(body); ok {
				c.log("prepare", pgCString(rest))
			}
			if _, err := up.Write(append(hdr[:], body...)); err != nil {
				return err
			}
			continue
		}
		if typ == 'Q' || typ == 'P' {
			c.log("query", fmt.Sprintf("(a statement of %d bytes, not logged)", size))
		}
		if typ == 'X' { // Terminate
			_, _ = up.Write(hdr[:])
			return io.EOF
		}
		if _, err := up.Write(hdr[:]); err != nil {
			return err
		}
		if _, err := io.CopyN(up, r, int64(size)); err != nil {
			return err
		}
	}
}

// --- messages ---

type pgServerError struct {
	raw []byte
	msg string
}

func (e *pgServerError) Error() string { return "the database refused the sign-in: " + e.msg }

func pgReadStartup(r *bufio.Reader) (uint32, []byte, error) {
	var hdr [8]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:4])
	if n < 8 || n > pgMaxStartup {
		return 0, nil, ErrProtocol
	}
	body := make([]byte, n-4)
	copy(body, hdr[4:])
	if _, err := io.ReadFull(r, body[4:]); err != nil {
		return 0, nil, err
	}
	return binary.BigEndian.Uint32(hdr[4:]), body, nil
}

// pgParams reads a startup message's name/value pairs (after the version).
func pgParams(body []byte) ([][2]string, error) {
	var out [][2]string
	rest := body[4:]
	for len(rest) > 0 && rest[0] != 0 {
		k, r1, ok := pgCut(rest)
		if !ok {
			return nil, ErrProtocol
		}
		v, r2, ok := pgCut(r1)
		if !ok {
			return nil, ErrProtocol
		}
		out = append(out, [2]string{k, v})
		rest = r2
	}
	return out, nil
}

func pgReadMsg(r *bufio.Reader, max int) (byte, []byte, []byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, nil, err
	}
	n := int(binary.BigEndian.Uint32(hdr[1:]))
	if n < 4 || n-4 > max {
		return 0, nil, nil, ErrProtocol
	}
	raw := make([]byte, 5+n-4)
	copy(raw, hdr[:])
	if _, err := io.ReadFull(r, raw[5:]); err != nil {
		return 0, nil, nil, err
	}
	return hdr[0], raw[5:], raw, nil
}

// pgFrame is a message: typ (none if 0), length, body.
func pgFrame(typ byte, body []byte) []byte {
	var b []byte
	if typ != 0 {
		b = append(b, typ)
	}
	b = binary.BigEndian.AppendUint32(b, uint32(len(body)+4))
	return append(b, body...)
}

func pgSend(w io.Writer, typ byte, body []byte) error {
	_, err := w.Write(pgFrame(typ, body))
	return err
}

// pgFatal sends the client a FATAL error.
func pgFatal(w io.Writer, code, msg string) {
	var b []byte
	for _, f := range [][2]string{{"S", "FATAL"}, {"V", "FATAL"}, {"C", code}, {"M", msg}} {
		b = append(append(append(b, f[0][0]), f[1]...), 0)
	}
	_ = pgSend(w, 'E', append(b, 0))
}

func pgErrorText(body []byte) string {
	for len(body) > 0 && body[0] != 0 {
		field := body[0]
		v, rest, ok := pgCut(body[1:])
		if !ok {
			break
		}
		if field == 'M' {
			return v
		}
		body = rest
	}
	return "unknown error"
}

func pgCut(b []byte) (string, []byte, bool) {
	for i, c := range b {
		if c == 0 {
			return string(b[:i]), b[i+1:], true
		}
	}
	return "", nil, false
}

func pgCString(b []byte) string {
	s, _, ok := pgCut(b)
	if !ok {
		return string(b)
	}
	return s
}

func pgCStrings(b []byte) []string {
	var out []string
	for len(b) > 0 && b[0] != 0 {
		s, rest, ok := pgCut(b)
		if !ok {
			break
		}
		out = append(out, s)
		b = rest
	}
	return out
}
