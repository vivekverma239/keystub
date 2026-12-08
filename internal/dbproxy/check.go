package dbproxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

// Check signs in to the database once, as Serve would, and says how far
// it got: the onboarding test of a saved connection string ("Test
// connection" in the dashboard, keystub init and doctor). It sends no
// statement but what signing in needs (and a version query where that is
// free), and never returns the connection string or its password.

// Stage is where a check failed.
type Stage string

const (
	StageResolve  Stage = "resolve"  // the host name doesn't resolve
	StageConnect  Stage = "connect"  // no answer on the port: a firewall or allow-list, often
	StagePrivate  Stage = "private"  // a private address, which the gateway doesn't connect to
	StageTLS      Stage = "tls"      // TLS needed, refused or not verified
	StageAuth     Stage = "auth"     // the user or password was turned down
	StageDatabase Stage = "database" // the database named doesn't exist, or the user can't use it
	StageProtocol Stage = "protocol" // not that kind of server, or an option Keystub doesn't speak
)

// ErrPrivate is a dial refused because the address is private. The
// gateway's dialer wraps it, so Check can tell it from a firewall.
var ErrPrivate = errors.New("the database is at a private address, which the gateway doesn't connect to")

// CheckResult is what a check found. Message is a person's sentence: the
// database's own refusal or Keystub's, never the connection string.
type CheckResult struct {
	OK       bool     `json:"ok"`
	Protocol Protocol `json:"protocol"`
	Host     string   `json:"host,omitempty"`
	Server   string   `json:"server,omitempty"` // the server's version, when it says
	Ms       int64    `json:"ms,omitempty"`
	Stage    Stage    `json:"stage,omitempty"`
	Message  string   `json:"message,omitempty"`
}

// Check connects to t and signs in, within ctx (and 20 seconds at most).
func Check(ctx context.Context, t Target, c Config) CheckResult {
	if c.Dial == nil {
		d := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
		c.Dial = d.DialContext
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	res := CheckResult{Protocol: t.Protocol}
	// A dial's own error is marked, so it is never taken for the
	// database's answer, whichever of several hosts it came from. Each
	// connection's deadlines are held to the check's, which the
	// protocols' own longer ones would otherwise pass.
	limit, _ := ctx.Deadline()
	// answered is whether any server sent a byte: a TCP proxy in front of
	// a database that's down (Fly's, a load balancer) accepts the
	// connection and then drops it, which is no answer, not a wrong server.
	var answered atomic.Bool
	dial := c.Dial
	c.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := dial(ctx, network, addr)
		if err != nil {
			return nil, &dialError{err}
		}
		_ = conn.SetDeadline(limit)
		return &cappedConn{Conn: conn, limit: limit, answered: &answered}, nil
	}
	start := time.Now()
	var server string
	var err error
	switch t.Protocol {
	case Postgres:
		server, err = checkPostgres(ctx, t, c, &res)
	case MySQL:
		server, err = checkMySQL(ctx, t, c, &res)
	case MongoDB:
		server, err = checkMongo(ctx, t, c, &res)
	case Redis:
		server, err = checkRedis(ctx, t, c, &res)
	default:
		res.Stage, res.Message = StageProtocol, "Keystub doesn't speak "+string(t.Protocol)
		return res
	}
	if err == nil {
		res.OK, res.Server, res.Ms = true, server, time.Since(start).Milliseconds()
		return res
	}
	res.Stage, res.Message = classify(err)
	if !answered.Load() && (res.Stage == StageProtocol || res.Stage == StageTLS) {
		if m, ok := noAnswer(err); ok {
			res.Stage, res.Message = StageConnect, m
		}
	}
	return res
}

// dialError is a dial that failed: no server answered.
type dialError struct{ err error }

func (e *dialError) Error() string { return e.err.Error() }
func (e *dialError) Unwrap() error { return e.err }

// cappedConn never lets a deadline go past limit, and notes when the
// server sends anything.
type cappedConn struct {
	net.Conn
	limit    time.Time
	answered *atomic.Bool
}

func (c *cappedConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 {
		c.answered.Store(true)
	}
	return n, err
}

func (c *cappedConn) cap(t time.Time) time.Time {
	if t.IsZero() || t.After(c.limit) {
		return c.limit
	}
	return t
}

func (c *cappedConn) SetDeadline(t time.Time) error      { return c.Conn.SetDeadline(c.cap(t)) }
func (c *cappedConn) SetReadDeadline(t time.Time) error  { return c.Conn.SetReadDeadline(c.cap(t)) }
func (c *cappedConn) SetWriteDeadline(t time.Time) error { return c.Conn.SetWriteDeadline(c.cap(t)) }

// classify says which stage err comes from, and the sentence to show.
func classify(err error) (Stage, string) {
	var se *stagedError
	if errors.As(err, &se) {
		return se.stage, se.msg
	}
	var de *dialError
	if errors.Is(err, ErrPrivate) {
		return StagePrivate, ErrPrivate.Error()
	}
	if errors.As(err, &de) {
		var dns *net.DNSError
		switch {
		case errors.Is(err, ErrPrivate):
			return StagePrivate, ErrPrivate.Error()
		case errors.As(err, &dns) && dns.IsNotFound:
			return StageResolve, "the host name " + dns.Name + " doesn't resolve"
		case errors.As(err, &dns):
			return StageResolve, "the host name " + dns.Name + " couldn't be looked up"
		case errors.Is(err, context.DeadlineExceeded) || isTimeout(err):
			return StageConnect, "the database didn't answer within 10 seconds"
		}
		return StageConnect, "the database didn't accept the connection (" + oneLine(dialMessage(err)) + ")"
	}
	var pe *pgServerError
	var me *myServerError
	var mo *mongoServerError
	var re *rdServerError
	switch {
	case errors.As(err, &pe):
		code := pgErrorCode(pe.raw)
		switch {
		case code == "28P01" || code == "28000":
			return StageAuth, pe.msg
		case code == "3D000" || code == "42501":
			return StageDatabase, pe.msg
		}
		return StageProtocol, pe.msg
	case errors.As(err, &me):
		var code uint16
		if len(me.payload) >= 3 {
			code = binary.LittleEndian.Uint16(me.payload[1:3])
		}
		switch code {
		case 1045, 1698, 1251:
			return StageAuth, me.msg
		case 1044, 1049:
			return StageDatabase, me.msg
		case 3159: // the server requires secure transport
			return StageTLS, me.msg
		}
		return StageProtocol, me.msg
	case errors.As(err, &mo):
		switch mo.code {
		case 18:
			return StageAuth, mo.msg
		case 13:
			return StageDatabase, mo.msg
		}
		return StageProtocol, mo.msg
	case errors.As(err, &re):
		m := strings.ToUpper(re.msg)
		switch {
		case strings.Contains(m, "UNKNOWN COMMAND"):
			// Never the rest: Redis quotes the command's arguments, which
			// for AUTH is the password.
			return StageProtocol, "the server doesn't know a command Keystub signs in with (AUTH or SELECT): is it Redis, with AUTH enabled?"
		case strings.HasPrefix(m, "WRONGPASS"), strings.HasPrefix(m, "NOAUTH"), strings.Contains(m, "PASSWORD"), strings.Contains(m, "AUTH"):
			return StageAuth, re.msg
		case strings.Contains(m, "DB INDEX"):
			return StageDatabase, re.msg
		}
		return StageProtocol, re.msg
	case isTLSError(err):
		var op *net.OpError
		if errors.As(err, &op) && op.Err != nil {
			// A socket error during the handshake: without its addresses.
			return StageTLS, "the TLS handshake failed: " + oneLine(op.Err.Error())
		}
		return StageTLS, oneLine(err.Error())
	case errors.Is(err, context.DeadlineExceeded) || isTimeout(err):
		return StageProtocol, "the server stopped answering while signing in"
	}
	return StageProtocol, oneLine(dialMessage(err))
}

// noAnswer is the sentence for err when no server sent a byte: the
// connection was closed or reset, or went quiet, before anything answered.
func noAnswer(err error) (string, bool) {
	switch {
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, syscall.ECONNRESET), errors.Is(err, syscall.EPIPE), errors.Is(err, net.ErrClosed):
		return "the connection was closed before anything answered: is the database running and open to Keystub's gateway, and is it the right kind of server on that port?", true
	case errors.Is(err, context.DeadlineExceeded) || isTimeout(err):
		return "the connection opened, but nothing answered: is the database running, and is it the right kind of server on that port?", true
	}
	return "", false
}

// stagedError is an error a check step already placed.
type stagedError struct {
	stage Stage
	msg   string
}

func (e *stagedError) Error() string { return e.msg }

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func isTLSError(err error) bool {
	var rh tls.RecordHeaderError
	var cv *tls.CertificateVerificationError
	var ua x509.UnknownAuthorityError
	var hn x509.HostnameError
	var ci x509.CertificateInvalidError
	if errors.As(err, &rh) || errors.As(err, &cv) || errors.As(err, &ua) || errors.As(err, &hn) || errors.As(err, &ci) || errors.Is(err, errClearText) || errors.Is(err, errMyFullAuthTLS) || errors.Is(err, errMyFullAuth) {
		return true
	}
	m := err.Error()
	return strings.HasPrefix(m, "tls:") || strings.Contains(m, "TLS")
}

// dialMessage is a dial error without the address (the host is shown
// beside it anyway).
func dialMessage(err error) string {
	var op *net.OpError
	if errors.As(err, &op) && op.Err != nil {
		return op.Err.Error()
	}
	return err.Error()
}

func oneLine(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 300 {
		s = s[:300] + "…"
	}
	return s
}

// pgErrorCode is the SQLSTATE of an ErrorResponse frame.
func pgErrorCode(raw []byte) string {
	if len(raw) < 5 {
		return ""
	}
	body := raw[5:]
	for len(body) > 0 && body[0] != 0 {
		field := body[0]
		v, rest, ok := pgCut(body[1:])
		if !ok {
			break
		}
		if field == 'C' {
			return v
		}
		body = rest
	}
	return ""
}

func checkPostgres(ctx context.Context, t Target, c Config, res *CheckResult) (string, error) {
	pt, err := parsePostgresURL(t.URL)
	if err != nil {
		return "", &stagedError{StageProtocol, strings.TrimPrefix(err.Error(), "dbproxy: ")}
	}
	res.Host = pt.host
	conn, r, err := pgConnect(ctx, pt, nil, c)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	// After AuthenticationOk the server sends its parameters, then
	// ReadyForQuery; server_version is among them.
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	version := ""
	for {
		typ, msg, raw, err := pgReadMsg(r, 1<<20)
		if err != nil {
			return version, nil // signed in; the version is a nicety
		}
		switch typ {
		case 'S':
			if k, rest, ok := pgCut(msg); ok && k == "server_version" {
				version, _, _ = pgCut(rest)
				version = "PostgreSQL " + version
			}
		case 'E':
			return "", &pgServerError{raw: raw, msg: pgErrorText(msg)}
		case 'Z':
			_ = pgSend(conn, 'X', nil)
			return version, nil
		}
	}
}

func checkMySQL(ctx context.Context, t Target, c Config, res *CheckResult) (string, error) {
	mt, err := parseMySQLURL(t.URL)
	if err != nil {
		return "", &stagedError{StageProtocol, strings.TrimPrefix(err.Error(), "dbproxy: ")}
	}
	res.Host = mt.host
	conn, r, g, err := myDial(ctx, mt, c)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	// A client that offered what a plain driver offers, and asked for no
	// database of its own.
	h := myHello{caps: g.caps & myPassable}
	s, err := mySignIn(ctx, conn, r, g, mt, h, c)
	if err != nil {
		return "", err
	}
	defer s.conn.Close()
	_ = myWrite(s.conn, 0, []byte{0x01}) // COM_QUIT
	return "MySQL " + g.version, nil
}

func checkMongo(ctx context.Context, t Target, c Config, res *CheckResult) (string, error) {
	mt, err := parseMongoURL(t.URL)
	if err != nil {
		return "", &stagedError{StageProtocol, strings.TrimPrefix(err.Error(), "dbproxy: ")}
	}
	if len(mt.hosts) > 0 {
		res.Host, _, _ = strings.Cut(mt.hosts[0], ":")
		if h, _, err := net.SplitHostPort(mt.hosts[0]); err == nil {
			res.Host = h
		}
	}
	if mt.srv {
		if err := resolveSRV(ctx, &mt); err != nil {
			return "", &stagedError{StageResolve, "the +srv name doesn't resolve: " + oneLine(err.Error())}
		}
	}
	mc, err := mongoConnect(ctx, mt, nil, c)
	if err != nil {
		return "", err
	}
	defer mc.conn.Close()
	_ = mc.conn.SetDeadline(time.Now().Add(10 * time.Second))
	version := ""
	if reply, err := mc.command(bsonDoc{bInt32("buildInfo", 1), bStr("$db", "admin")}); err == nil && mongoOK(reply) == nil {
		if v := reply.get("version").str(); v != "" {
			version = "MongoDB " + v
		}
	}
	return version, nil
}

func checkRedis(ctx context.Context, t Target, c Config, res *CheckResult) (string, error) {
	rt, err := parseRedisURL(t.URL)
	if err != nil {
		return "", &stagedError{StageProtocol, strings.TrimPrefix(err.Error(), "dbproxy: ")}
	}
	res.Host = rt.host
	conn, err := c.Dial(ctx, "tcp", net.JoinHostPort(rt.host, rt.port))
	if err != nil {
		return "", err
	}
	defer conn.Close()
	if rt.tls != tlsDisable {
		if conn, err = tlsHandshake(ctx, conn, rt.tls.config(rt.host, c.RootCAs)); err != nil {
			return "", err
		}
		defer conn.Close()
	}
	r := bufio.NewReader(conn)
	if err := rdSignIn(conn, r, rt); err != nil {
		return "", err
	}
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write([]byte("*1\r\n$4\r\nPING\r\n")); err != nil {
		return "", err
	}
	line, err := r.ReadString('\n')
	if err != nil {
		return "", err
	}
	if !strings.HasPrefix(line, "+PONG") {
		if strings.HasPrefix(line, "-") {
			return "", &rdServerError{raw: line, msg: strings.TrimSpace(line[1:])}
		}
		return "", &stagedError{StageProtocol, "the server didn't answer PING as Redis does"}
	}
	return "", nil
}
