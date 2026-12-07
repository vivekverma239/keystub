package dbproxy

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Redis: https://redis.io/docs/latest/develop/reference/protocol-spec/

const (
	// rdMaxBulk is Redis's own limit on one string (proto-max-bulk-len).
	rdMaxBulk = 512 << 20
	// rdMaxArgs bounds a command's argument count.
	rdMaxArgs = 1 << 30
	// rdMaxInline is Redis's limit on an inline command line.
	rdMaxInline = 64 << 10
	// rdMaxKept bounds an argument read whole: a command's name, and the
	// arguments of the commands that may be refused (AUTH, HELLO, …).
	rdMaxKept = 64 << 10
	// rdMaxRefusable bounds a command read whole to decide whether to
	// refuse it (AUTH, HELLO, MIGRATE, RESET): its arguments and its bytes
	// in all. Past either the connection is closed.
	rdMaxRefusableArgs  = 64
	rdMaxRefusableBytes = 64 << 10
)

// rdTarget is a parsed redis:// or rediss:// connection string.
type rdTarget struct {
	host, port, user, password string
	db                         int
	tls                        tlsMode
}

// parseRedisURL reads redis://[user:]pass@host:port/db; rediss:// is TLS,
// verified unless ?ssl_cert_reqs=none or ?insecure=true.
func parseRedisURL(raw string) (rdTarget, error) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "redis" && u.Scheme != "rediss") {
		return rdTarget{}, errors.New("dbproxy: not a redis:// connection string")
	}
	t := rdTarget{port: "6379", tls: tlsDisable}
	if h, p, err := net.SplitHostPort(u.Host); err == nil {
		t.host, t.port = h, p
	} else {
		t.host = strings.Trim(u.Host, "[]")
	}
	if t.host == "" {
		return rdTarget{}, errors.New("dbproxy: the connection string has no host")
	}
	if u.User != nil {
		t.user = u.User.Username()
		t.password, _ = u.User.Password()
	}
	q := u.Query()
	db := strings.TrimPrefix(u.Path, "/")
	if v := q.Get("db"); v != "" {
		db = v
	}
	if db != "" {
		n, err := strconv.Atoi(db)
		if err != nil || n < 0 {
			return rdTarget{}, fmt.Errorf("dbproxy: database %q isn't a number", db)
		}
		t.db = n
	}
	if u.Scheme == "rediss" {
		t.tls = tlsVerifyFull
		switch strings.ToLower(q.Get("ssl_cert_reqs")) {
		case "", "required", "cert_required":
		case "none", "cert_none", "optional", "cert_optional":
			t.tls = tlsRequire
		default:
			return rdTarget{}, fmt.Errorf("dbproxy: ssl_cert_reqs %q isn't one Keystub knows", q.Get("ssl_cert_reqs"))
		}
		if q.Get("insecure") == "true" {
			t.tls = tlsRequire
		}
	}
	return t, nil
}

func serveRedis(ctx context.Context, client net.Conn, t Target, c Config) error {
	rt, err := parseRedisURL(t.URL)
	if err != nil {
		return err
	}
	cr := bufio.NewReaderSize(client, 64<<10)
	cw := bufio.NewWriterSize(client, 32<<10)

	up, err := c.Dial(ctx, "tcp", net.JoinHostPort(rt.host, rt.port))
	if err == nil && rt.tls != tlsDisable {
		up, err = tlsHandshake(ctx, up, rt.tls.config(rt.host, c.RootCAs))
	}
	fr := &rdFlushReader{w: cw}
	ur := bufio.NewReaderSize(fr, 32<<10)
	if err == nil {
		fr.r = up
		if err = rdSignIn(up, ur, rt); err != nil {
			up.Close()
		}
	}
	if err != nil {
		// The client speaks first: its first command gets the error.
		reply := "-ERR keystub: couldn't sign in to the database: " + rdOneLine(err.Error()) + "\r\n"
		var se *rdServerError
		if errors.As(err, &se) {
			reply = se.raw // the database's own refusal, as it sent it
		}
		_ = client.SetDeadline(time.Now().Add(30 * time.Second))
		if rdSkipCommand(cr) == nil {
			_, _ = client.Write([]byte(reply))
		}
		return err
	}
	defer up.Close()

	p := &rdProxy{c: c, client: client, cr: cr, uw: bufio.NewWriterSize(up, 32<<10), cw: cw}
	p.cond = sync.NewCond(&p.mu)
	done := make(chan struct{}, 2)
	go func() {
		err := p.relayClient()
		_ = p.uw.Flush()
		if errors.Is(err, io.EOF) {
			// The client is done sending: let the database's last replies
			// come back before closing.
			if cw, ok := up.(interface{ CloseWrite() error }); ok && cw.CloseWrite() == nil {
				done <- struct{}{}
				return
			}
		}
		up.Close()
		client.Close()
		done <- struct{}{}
	}()
	go func() {
		_ = p.relayServer(ur, fr)
		p.mu.Lock()
		p.closed = true
		p.cond.Broadcast()
		p.mu.Unlock()
		up.Close()
		client.Close()
		done <- struct{}{}
	}()
	<-done
	<-done
	return nil
}

// rdSignIn sends AUTH and SELECT as the target asks, reading each reply.
func rdSignIn(conn net.Conn, r *bufio.Reader, rt rdTarget) error {
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	var cmds [][]string
	switch {
	case rt.password != "" && rt.user != "":
		cmds = append(cmds, []string{"AUTH", rt.user, rt.password})
	case rt.password != "":
		cmds = append(cmds, []string{"AUTH", rt.password})
	}
	if rt.db != 0 {
		cmds = append(cmds, []string{"SELECT", strconv.Itoa(rt.db)})
	}
	for _, cmd := range cmds {
		if _, err := conn.Write(rdEncode(cmd...)); err != nil {
			return err
		}
		line, err := rdReadLine(r, 4096)
		if err != nil {
			return err
		}
		if len(line) > 0 && line[0] == '-' {
			return &rdServerError{raw: string(line) + "\r\n", msg: string(line[1:])}
		}
		if len(line) == 0 || line[0] != '+' {
			return fmt.Errorf("%w: unexpected reply to %s", ErrProtocol, cmd[0])
		}
	}
	_ = conn.SetDeadline(time.Time{})
	return nil
}

// rdProxy is one client connection, signed in.
type rdProxy struct {
	c      Config
	client net.Conn
	cr     *bufio.Reader // the client's commands
	uw     *bufio.Writer // to the database
	cw     *bufio.Writer // to the client

	// writeMu is held while a reply, or a refusal, is written to cw.
	writeMu sync.Mutex

	mu      sync.Mutex
	cond    *sync.Cond
	waiting int  // commands sent whose replies haven't come back
	push    bool // pub/sub, MONITOR or CLIENT REPLY: replies aren't counted
	closed  bool // the database's side is done
	gone    bool // the client closed while a refusal waited
}

// relayClient passes the client's commands to the database, logging each
// and answering the refused ones itself.
func (p *rdProxy) relayClient() error {
	for {
		if p.cr.Buffered() == 0 {
			if err := p.uw.Flush(); err != nil {
				return err
			}
		}
		b, err := p.cr.Peek(1)
		if err != nil {
			return err
		}
		if b[0] == '*' {
			err = p.multibulk()
		} else {
			err = p.inline()
		}
		if err != nil {
			return err
		}
	}
}

// multibulk relays a command sent as an array of bulk strings. Most are
// streamed to the database as they're read, keeping only what's logged.
func (p *rdProxy) multibulk() error {
	line, err := rdReadLine(p.cr, 64)
	if err != nil {
		return err
	}
	n, err := strconv.Atoi(string(line[1:]))
	if err != nil || n > rdMaxArgs {
		return p.protocolError("invalid multibulk length")
	}
	if n <= 0 {
		return nil // Redis ignores these, with no reply
	}
	name, err := p.readBulk(rdMaxKept)
	if err != nil {
		return err
	}
	lname := strings.ToLower(name)
	if rdMayRefuse[lname] {
		// Read whole, so bounded: no one signs in with 64 arguments.
		if n > rdMaxRefusableArgs {
			return fmt.Errorf("%w: %s with %d arguments; closed the connection", ErrProtocol, lname, n)
		}
		args, total := []string{name}, len(name)
		for i := 1; i < n; i++ {
			a, err := p.readBulk(rdMaxRefusableBytes - total)
			if err != nil {
				return err
			}
			args = append(args, a)
			total += len(a)
		}
		p.c.log("command", rdLogText(rdElide(args), false))
		if why := rdRefusal(args); why != "" {
			return p.refuse(why)
		}
		p.begin(args)
		_, err := p.uw.Write(rdEncode(args...))
		return err
	}

	p.begin([]string{name})
	if _, err := fmt.Fprintf(p.uw, "*%d\r\n$%d\r\n%s\r\n", n, len(name), name); err != nil {
		return err
	}
	args, kept, cut := []string{name}, len(name), false
	for i := 1; i < n; i++ {
		hdr, err := rdReadLine(p.cr, 64)
		if err != nil {
			return err
		}
		if len(hdr) == 0 || hdr[0] != '$' {
			return p.protocolError(fmt.Sprintf("expected '$', got '%s'", rdFirst(hdr)))
		}
		size, err := strconv.Atoi(string(hdr[1:]))
		if err != nil || size < 0 || size > rdMaxBulk {
			return p.protocolError("invalid bulk length")
		}
		if _, err := p.uw.Write(append(hdr, '\r', '\n')); err != nil {
			return err
		}
		rest := int64(size) + 2
		if kept < MaxText {
			keep := min(size, MaxText)
			buf := make([]byte, keep)
			if _, err := io.ReadFull(p.cr, buf); err != nil {
				return err
			}
			if _, err := p.uw.Write(buf); err != nil {
				return err
			}
			a := string(buf)
			if keep < size {
				a += "…"
			}
			args = append(args, a)
			kept += keep
			rest -= int64(keep)
		} else {
			cut = true
		}
		if _, err := io.CopyN(p.uw, p.cr, rest); err != nil {
			return err
		}
	}
	p.c.log("command", rdLogText(rdElide(args), cut))
	p.after(args)
	return nil
}

// inline relays a command sent as a plain line ("PING", "SET a 1").
func (p *rdProxy) inline() error {
	line, err := rdReadLine(p.cr, rdMaxInline)
	if errors.Is(err, ErrProtocol) {
		return p.protocolError("too big inline request")
	}
	if err != nil {
		return err
	}
	if bytes.ContainsAny(line, "'\"\\") {
		// Redis unquotes these ("AUTH" u p is AUTH): rather than read them
		// as it would, they aren't passed on.
		p.c.log("command", "(an inline command with quotes, refused)")
		return p.refuse("quoted inline commands aren't supported; use RESP")
	}
	args := strings.Fields(string(line))
	if len(args) == 0 {
		return nil // Redis ignores empty lines
	}
	p.c.log("command", rdLogText(rdElide(args), false))
	if why := rdRefusal(args); why != "" {
		return p.refuse(why)
	}
	p.begin(args)
	if _, err := p.uw.Write(append(line, '\r', '\n')); err != nil {
		return err
	}
	p.after(args)
	return nil
}

// rdPushers switch the connection to pushed messages: replies no longer
// match commands one to one.
var rdPushers = map[string]bool{"subscribe": true, "psubscribe": true, "ssubscribe": true, "monitor": true}

// begin counts a command about to be sent: one reply to wait for.
func (p *rdProxy) begin(args []string) {
	p.mu.Lock()
	if rdPushers[strings.ToLower(args[0])] {
		p.push = true
	}
	if !p.push {
		p.waiting++
	}
	p.mu.Unlock()
}

// after notes CLIENT REPLY OFF|SKIP, after which some commands get no
// reply: from then on replies aren't counted either.
func (p *rdProxy) after(args []string) {
	if len(args) >= 3 && strings.EqualFold(args[0], "client") && strings.EqualFold(args[1], "reply") &&
		(strings.EqualFold(args[2], "off") || strings.EqualFold(args[2], "skip")) {
		p.mu.Lock()
		p.push = true
		p.mu.Unlock()
	}
}

// refuse answers the client with an error in its reply's place: once the
// replies to the commands before it are through. When replies aren't
// counted, the place can't be known, so the connection is closed instead.
func (p *rdProxy) refuse(why string) error {
	if err := p.uw.Flush(); err != nil {
		return err
	}
	p.mu.Lock()
	if p.waiting > 0 && !p.push && !p.closed {
		// A reply may be long coming (BLPOP k 0): meanwhile, watch for the
		// client going away, so the wait ends with it.
		p.mu.Unlock()
		stop := p.watchClient()
		p.mu.Lock()
		for p.waiting > 0 && !p.push && !p.closed && !p.gone {
			p.cond.Wait()
		}
		p.mu.Unlock()
		stop()
		p.mu.Lock()
	}
	push, closed, gone := p.push, p.closed, p.gone
	p.mu.Unlock()
	if closed || gone {
		// Not io.EOF: the connection is closed both ways, not half.
		return net.ErrClosed
	}
	if push {
		return errors.New("dbproxy: refused a command while subscribed or monitoring (" + why + "); closed the connection")
	}
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	if _, err := p.cw.WriteString("-ERR keystub: " + why + "\r\n"); err != nil {
		return err
	}
	return p.cw.Flush()
}

// watchClient reads ahead of the client, while relayClient waits in
// refuse, to see it close: then gone is set. stop ends the watch (the read
// is cut short by a deadline); what was read stays in cr. A client that
// sends more than cr holds meanwhile counts as gone too.
func (p *rdProxy) watchClient() (stop func()) {
	done := make(chan struct{})
	var stopping atomic.Bool
	go func() {
		defer close(done)
		for {
			_, err := p.cr.Peek(p.cr.Buffered() + 1)
			if err == nil {
				continue
			}
			if stopping.Load() {
				return
			}
			p.mu.Lock()
			p.gone = true
			p.cond.Broadcast()
			p.mu.Unlock()
			return
		}
	}()
	return func() {
		stopping.Store(true)
		if p.client.SetReadDeadline(time.Unix(1, 0)) != nil {
			// No deadlines: the read can only end with the connection.
			p.client.Close()
		}
		<-done
		_ = p.client.SetReadDeadline(time.Time{})
	}
}

// protocolError answers a malformed command, as Redis does, and ends the
// connection.
func (p *rdProxy) protocolError(msg string) error {
	_ = p.refuse("Protocol error: " + msg)
	return fmt.Errorf("%w: %s", ErrProtocol, msg)
}

// readBulk reads one bulk string of at most max bytes, whole.
func (p *rdProxy) readBulk(max int) (string, error) {
	hdr, err := rdReadLine(p.cr, 64)
	if err != nil {
		return "", err
	}
	if len(hdr) == 0 || hdr[0] != '$' {
		return "", p.protocolError(fmt.Sprintf("expected '$', got '%s'", rdFirst(hdr)))
	}
	size, err := strconv.Atoi(string(hdr[1:]))
	if err != nil || size < 0 || size > rdMaxBulk {
		return "", p.protocolError("invalid bulk length")
	}
	if size > max {
		// Only commands read whole get here: closed, not answered.
		return "", fmt.Errorf("%w: an argument too long for a command read whole; closed the connection", ErrProtocol)
	}
	buf := make([]byte, size+2)
	if _, err := io.ReadFull(p.cr, buf); err != nil {
		return "", err
	}
	if buf[size] != '\r' || buf[size+1] != '\n' {
		return "", p.protocolError("bulk string not ended by CRLF")
	}
	return string(buf[:size]), nil
}

// relayServer passes the database's replies to the client, counting each
// one that answers a command.
func (p *rdProxy) relayServer(ur *bufio.Reader, fr *rdFlushReader) error {
	x := &rdReply{r: ur, w: p.cw}
	for {
		if _, err := ur.Peek(1); err != nil {
			return err
		}
		p.writeMu.Lock()
		fr.active = true
		push, err := x.frame(0)
		if err == nil && ur.Buffered() == 0 {
			err = p.cw.Flush()
		}
		fr.active = false
		p.writeMu.Unlock()
		if err != nil {
			return err
		}
		if !push {
			p.mu.Lock()
			if p.waiting > 0 {
				p.waiting--
			}
			p.cond.Broadcast()
			p.mu.Unlock()
		}
	}
}

// rdFlushReader reads from the database, first flushing what's waiting
// for the client when a reply is half written: a slow reply still flows.
type rdFlushReader struct {
	r      io.Reader
	w      *bufio.Writer
	active bool // only while relayServer holds writeMu
}

func (f *rdFlushReader) Read(b []byte) (int, error) {
	if f.active && f.w.Buffered() > 0 {
		if err := f.w.Flush(); err != nil {
			return 0, err
		}
	}
	return f.r.Read(b)
}

// rdReply copies one reply from r to w, reading only its framing.
type rdReply struct {
	r *bufio.Reader
	w io.Writer
}

// frame copies one value, reporting whether it was a RESP3 push (which
// answers no command).
func (x *rdReply) frame(depth int) (bool, error) {
	if depth > 256 {
		return false, fmt.Errorf("%w: replies nested too deep", ErrProtocol)
	}
	l, err := x.line()
	if err != nil {
		return false, err
	}
	if l == "" {
		return false, fmt.Errorf("%w: empty reply line", ErrProtocol)
	}
	switch l[0] {
	case '+', '-', ':', '_', '#', ',', '(':
		return false, nil
	case '$', '!', '=':
		if l[1:] == "?" { // a streamed string: ;n chunks to ;0
			for {
				cl, err := x.line()
				if err != nil {
					return false, err
				}
				n, err := strconv.ParseInt(strings.TrimPrefix(cl, ";"), 10, 64)
				if err != nil || cl == "" || cl[0] != ';' || n < 0 {
					return false, fmt.Errorf("%w: bad string chunk", ErrProtocol)
				}
				if n == 0 {
					return false, nil
				}
				if _, err := io.CopyN(x.w, x.r, n+2); err != nil {
					return false, err
				}
			}
		}
		n, err := strconv.ParseInt(l[1:], 10, 64)
		if err != nil {
			return false, fmt.Errorf("%w: bad length %q", ErrProtocol, l)
		}
		if n < 0 {
			return false, nil
		}
		_, err = io.CopyN(x.w, x.r, n+2)
		return false, err
	case '*', '~', '>', '%', '|':
		per := int64(1)
		if l[0] == '%' || l[0] == '|' {
			per = 2
		}
		if l[1:] == "?" { // a streamed aggregate, to "."
			for {
				b, err := x.r.Peek(1)
				if err != nil {
					return false, err
				}
				if b[0] == '.' {
					if _, err := x.line(); err != nil {
						return false, err
					}
					break
				}
				if _, err := x.frame(depth + 1); err != nil {
					return false, err
				}
			}
		} else {
			n, err := strconv.ParseInt(l[1:], 10, 64)
			if err != nil {
				return false, fmt.Errorf("%w: bad count %q", ErrProtocol, l)
			}
			for i := int64(0); i < n*per; i++ {
				if _, err := x.frame(depth + 1); err != nil {
					return false, err
				}
			}
		}
		if l[0] == '|' {
			// Attributes come before the value they describe.
			return x.frame(depth + 1)
		}
		return l[0] == '>', nil
	}
	return false, fmt.Errorf("%w: unknown reply type %q", ErrProtocol, l[0])
}

// line copies one line, returning its first bytes without the line end.
func (x *rdReply) line() (string, error) {
	var head []byte
	for {
		b, err := x.r.ReadSlice('\n')
		if len(b) > 0 {
			if _, werr := x.w.Write(b); werr != nil {
				return "", werr
			}
			if len(head) < 64 {
				head = append(head, b[:min(len(b), 64-len(head))]...)
			}
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		if err != nil {
			return "", err
		}
		return strings.TrimRight(string(head), "\r\n"), nil
	}
}

// --- commands ---

// rdMayRefuse are the commands read whole to decide whether to refuse.
var rdMayRefuse = map[string]bool{"auth": true, "hello": true, "migrate": true, "reset": true}

// rdRefusal says why a command isn't passed on, or "" if it is. Keystub
// signs in for the client, so the client can't sign in as anyone else.
func rdRefusal(args []string) string {
	switch strings.ToLower(args[0]) {
	case "auth":
		return "AUTH isn't passed on: Keystub signs in to the database for you"
	case "hello":
		if rdHelloAuth(args) {
			return "HELLO with AUTH isn't passed on: Keystub signs in to the database for you (send HELLO without AUTH)"
		}
	case "migrate":
		return "MIGRATE isn't passed on: it sends data to another server"
	case "reset":
		return "RESET isn't passed on: it would sign the connection out"
	}
	return ""
}

// rdHelloAuth reports whether HELLO [protover] [AUTH user pass] [SETNAME
// name] has an AUTH clause.
func rdHelloAuth(args []string) bool {
	i := 1
	if i < len(args) && !strings.EqualFold(args[i], "auth") && !strings.EqualFold(args[i], "setname") {
		i++ // the protocol version
	}
	for ; i < len(args); i++ {
		switch strings.ToLower(args[i]) {
		case "auth":
			return true
		case "setname":
			i++
		}
	}
	return false
}

// rdElide replaces passwords in a command's arguments with "…".
func rdElide(args []string) []string {
	out := append([]string(nil), args...)
	hide := func(i int) {
		if i < len(out) {
			out[i] = "…"
		}
	}
	switch strings.ToLower(out[0]) {
	case "auth":
		for i := 1; i < len(out); i++ {
			hide(i)
		}
	case "hello", "migrate":
		for i := 1; i < len(out); i++ {
			switch strings.ToLower(out[i]) {
			case "auth":
				if strings.EqualFold(out[0], "migrate") {
					hide(i + 1)
				} else {
					hide(i + 1)
					hide(i + 2)
				}
			case "auth2":
				hide(i + 1)
				hide(i + 2)
			}
		}
	case "acl":
		if len(out) > 1 && strings.EqualFold(out[1], "setuser") {
			for i := 3; i < len(out); i++ {
				if a := out[i]; a != "" && strings.ContainsAny(a[:1], "><#!") {
					out[i] = a[:1] + "…"
				}
			}
		}
	case "config":
		if len(out) > 1 && strings.EqualFold(out[1], "set") {
			for i := 2; i+1 < len(out); i += 2 {
				switch strings.ToLower(out[i]) {
				case "requirepass", "masterauth", "masteruser":
					hide(i + 1)
				}
			}
		}
	}
	return out
}

// rdLogText is a command as it's logged: arguments quoted where needed.
func rdLogText(args []string, cut bool) string {
	var b strings.Builder
	for i, a := range args {
		if i > 0 {
			b.WriteByte(' ')
		}
		if b.Len() > MaxText {
			break
		}
		if rdNeedsQuote(a) {
			b.WriteString(strconv.Quote(a))
		} else {
			b.WriteString(a)
		}
	}
	if cut {
		b.WriteString(" …")
	}
	return b.String()
}

func rdNeedsQuote(a string) bool {
	if a == "" {
		return true
	}
	for _, r := range a {
		if r == ' ' || r == '"' || r == '\'' || r == '\\' || !strconv.IsPrint(r) {
			return true
		}
	}
	return false
}

// --- wire ---

type rdServerError struct {
	raw string
	msg string
}

func (e *rdServerError) Error() string { return "the database refused the sign-in: " + e.msg }

// rdEncode is a command as an array of bulk strings.
func rdEncode(args ...string) []byte {
	b := fmt.Appendf(nil, "*%d\r\n", len(args))
	for _, a := range args {
		b = fmt.Appendf(b, "$%d\r\n%s\r\n", len(a), a)
	}
	return b
}

// rdReadLine reads a line of at most max bytes, without its line end.
func rdReadLine(r *bufio.Reader, max int) ([]byte, error) {
	var line []byte
	for {
		b, err := r.ReadSlice('\n')
		line = append(line, b...)
		if len(line) > max+2 {
			return nil, fmt.Errorf("%w: line too long", ErrProtocol)
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		if err != nil {
			return nil, err
		}
		line = bytes.TrimSuffix(line[:len(line)-1], []byte{'\r'})
		return line, nil
	}
}

// rdSkipCommand reads and drops one command.
func rdSkipCommand(r *bufio.Reader) error {
	line, err := rdReadLine(r, rdMaxInline)
	if err != nil || len(line) == 0 || line[0] != '*' {
		return err
	}
	n, err := strconv.Atoi(string(line[1:]))
	if err != nil {
		return ErrProtocol
	}
	for i := 0; i < n; i++ {
		hdr, err := rdReadLine(r, 64)
		if err != nil {
			return err
		}
		size, err := strconv.Atoi(string(bytes.TrimPrefix(hdr, []byte{'$'})))
		if err != nil || size < 0 || size > rdMaxBulk {
			return ErrProtocol
		}
		if _, err := r.Discard(size + 2); err != nil {
			return err
		}
	}
	return nil
}

func rdFirst(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	return string(b[:1])
}

func rdOneLine(s string) string {
	return strings.NewReplacer("\r", " ", "\n", " ").Replace(s)
}
