package dbproxy

import (
	"bufio"
	"context"
	"crypto/md5"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// MongoDB: https://www.mongodb.com/docs/manual/reference/mongodb-wire-protocol/
//
// The box's driver connects with no credentials (and directConnection=true).
// Keystub reads its first message, connects to the database (the primary,
// when the string lists a replica set), signs in with SCRAM, then passes
// the driver's messages on unchanged, but for these:
//
//   - sign-in commands from the driver are answered with an error;
//   - its hello drops speculativeAuthenticate, saslSupportedMechs,
//     compression (OP_COMPRESSED isn't spoken) and client (the metadata
//     went in Keystub's own first hello, and may only be sent once);
//   - hello replies drop saslSupportedMechs and speculativeAuthenticate.
//
// SCRAM-SHA-256 runs the password through SASLprep, which Keystub doesn't:
// for ASCII passwords it changes nothing, but a password with other
// characters may need to be stored in its normalised form.

const (
	opReply      = 1
	opQuery      = 2004
	opCompressed = 2012
	opMsg        = 2013
	// mongoMaxMessage bounds a message, a little above the server's 48 MB.
	mongoMaxMessage = 48 << 20

	msgChecksum   = 1 << 0
	msgMoreToCome = 1 << 1
)

// mongoTarget is a parsed mongodb:// or mongodb+srv:// connection string.
type mongoTarget struct {
	hosts          []string // host:port; for +srv, the one name to look up
	srv            bool
	user, password string
	authSource     string
	authSourceSet  bool // given in the string, not defaulted
	mechanism      string
	tls            tlsMode
	direct         bool
}

// parseMongoURL reads a MongoDB connection string. It doesn't look up
// +srv names: resolveSRV does.
func parseMongoURL(raw string) (mongoTarget, error) {
	var t mongoTarget
	scheme, rest, ok := strings.Cut(raw, "://")
	scheme = strings.ToLower(scheme)
	switch {
	case !ok:
		return t, errors.New("dbproxy: not a mongodb:// connection string")
	case scheme == "mongodb":
	case scheme == "mongodb+srv":
		t.srv = true
	default:
		return t, errors.New("dbproxy: not a mongodb:// connection string")
	}
	authority, path := rest, ""
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		authority, path = rest[:i], rest[i+1:]
	} else if i := strings.IndexByte(rest, '?'); i >= 0 {
		authority, path = rest[:i], rest[i:]
	}
	path, query, _ := strings.Cut(path, "?")

	if at := strings.LastIndexByte(authority, '@'); at >= 0 {
		userinfo := authority[:at]
		authority = authority[at+1:]
		u, p, _ := strings.Cut(userinfo, ":")
		var err1, err2 error
		t.user, err1 = url.PathUnescape(u)
		t.password, err2 = url.PathUnescape(p)
		if err1 != nil || err2 != nil {
			return t, errors.New("dbproxy: the connection string's user or password isn't escaped properly")
		}
	}
	for _, h := range strings.Split(authority, ",") {
		if h == "" {
			return t, errors.New("dbproxy: the connection string has no host")
		}
		if t.srv {
			if strings.Contains(h, ":") {
				return t, errors.New("dbproxy: a mongodb+srv:// string takes a host name without a port")
			}
			t.hosts = append(t.hosts, h)
			continue
		}
		host, port, err := net.SplitHostPort(h)
		if err != nil {
			host, port = strings.Trim(h, "[]"), "27017"
		}
		if host == "" || strings.ContainsAny(port, ":[]") || !isPort(port) {
			return t, fmt.Errorf("dbproxy: %q isn't a host Keystub can reach", h)
		}
		t.hosts = append(t.hosts, net.JoinHostPort(host, port))
	}
	if t.srv && len(t.hosts) != 1 {
		return t, errors.New("dbproxy: a mongodb+srv:// string takes one host name")
	}
	db, err := url.PathUnescape(path)
	if err != nil {
		return t, errors.New("dbproxy: the connection string's database isn't escaped properly")
	}

	values, err := url.ParseQuery(query)
	if err != nil {
		return t, errors.New("dbproxy: the connection string's options aren't valid")
	}
	q := map[string]string{} // option names are case-insensitive
	for k, v := range values {
		q[strings.ToLower(k)] = v[len(v)-1]
	}
	boolOpt := func(name string) (bool, bool, error) {
		v, ok := q[strings.ToLower(name)]
		if !ok {
			return false, false, nil
		}
		switch v {
		case "true":
			return true, true, nil
		case "false":
			return false, true, nil
		}
		return false, false, fmt.Errorf("dbproxy: %s=%q isn't true or false", name, v)
	}

	useTLS := t.srv
	for _, name := range []string{"ssl", "tls"} {
		v, set, err := boolOpt(name)
		if err != nil {
			return t, err
		}
		if set {
			useTLS = v
		}
	}
	t.tls = tlsDisable
	if useTLS {
		t.tls = tlsVerifyFull
		if v, _, err := boolOpt("tlsAllowInvalidHostnames"); err != nil {
			return t, err
		} else if v {
			t.tls = tlsVerifyCA
		}
		for _, name := range []string{"tlsInsecure", "tlsAllowInvalidCertificates"} {
			v, _, err := boolOpt(name)
			if err != nil {
				return t, err
			}
			if v {
				t.tls = tlsRequire
			}
		}
	}

	t.authSource = db
	if v, ok := q["authsource"]; ok && v != "" {
		t.authSource, t.authSourceSet = v, true
	}
	if t.authSource == "" {
		t.authSource = "admin"
	}
	switch m := q["authmechanism"]; m {
	case "", "DEFAULT":
	case "SCRAM-SHA-256", "SCRAM-SHA-1":
		t.mechanism = m
	default:
		return t, fmt.Errorf("dbproxy: authMechanism %s isn't one Keystub signs in with (SCRAM-SHA-256, SCRAM-SHA-1)", m)
	}
	if t.mechanism != "" && t.user == "" {
		return t, errors.New("dbproxy: the connection string names a sign-in mechanism but no user")
	}
	direct, _, err := boolOpt("directConnection")
	if err != nil {
		return t, err
	}
	if direct && (t.srv || len(t.hosts) > 1) {
		return t, errors.New("dbproxy: directConnection=true takes one host and no +srv")
	}
	t.direct = direct
	return t, nil
}

func isPort(s string) bool {
	if s == "" || len(s) > 5 {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// resolveSRV looks up a +srv name's hosts, and its TXT record's
// authSource when the string didn't give one.
func resolveSRV(ctx context.Context, t *mongoTarget) error {
	name := t.hosts[0]
	_, records, err := net.DefaultResolver.LookupSRV(ctx, "mongodb", "tcp", name)
	if err != nil {
		return fmt.Errorf("looking up %s: %w", name, err)
	}
	var hosts []string
	for _, r := range records {
		target := strings.TrimSuffix(r.Target, ".")
		if !srvHostOK(name, target) {
			return fmt.Errorf("the SRV record for %s points outside its domain (%s)", name, target)
		}
		hosts = append(hosts, net.JoinHostPort(target, fmt.Sprint(r.Port)))
	}
	if len(hosts) == 0 {
		return fmt.Errorf("%s has no SRV records", name)
	}
	t.hosts = hosts
	txts, err := net.DefaultResolver.LookupTXT(ctx, name)
	if err != nil || len(txts) == 0 {
		return nil // a TXT record is optional
	}
	opts, err := url.ParseQuery(strings.Join(txts, ""))
	if err != nil {
		return nil
	}
	for k, v := range opts {
		if strings.EqualFold(k, "authSource") && !t.authSourceSet && len(v) > 0 && v[0] != "" {
			t.authSource = v[0]
		}
	}
	return nil
}

// srvHostOK says whether an SRV target is in the name's parent domain (for
// a name of three labels or more) or under the name itself, as drivers
// require.
func srvHostOK(name, target string) bool {
	name, target = strings.ToLower(name), strings.ToLower(target)
	domain := name
	if strings.Count(name, ".") >= 2 {
		_, domain, _ = strings.Cut(name, ".")
	}
	return strings.HasSuffix(target, "."+domain)
}

func serveMongo(ctx context.Context, client net.Conn, t Target, c Config) error {
	mt, err := parseMongoURL(t.URL)
	if err != nil {
		return err
	}
	_ = client.SetDeadline(time.Now().Add(30 * time.Second))
	cr := bufio.NewReader(client)
	cw := &mongoWriter{w: client}

	// The driver's first message, normally its hello: its client metadata
	// goes in Keystub's own first hello to the database.
	first, err := mongoReadMsg(cr)
	if err != nil {
		return err
	}
	var meta *bsonElem
	if cmd, doc := mongoCommandOf(first); isHello(cmd) {
		if e := doc.get("client"); e.typ == btDocument {
			meta = &e
		}
	}

	if mt.srv {
		if err := resolveSRV(ctx, &mt); err != nil {
			mongoRefuse(cw, first, "keystub: couldn't find the database: "+err.Error(), 6)
			return err
		}
	}
	up, err := mongoConnect(ctx, mt, meta, c)
	if err != nil {
		code := int32(6) // HostUnreachable
		var se *mongoServerError
		if errors.As(err, &se) {
			code = se.code
		}
		mongoRefuse(cw, first, "keystub: couldn't sign in to the database: "+err.Error(), code)
		return err
	}
	defer up.conn.Close()
	_ = client.SetDeadline(time.Time{})

	hellos := &mongoHellos{ids: map[int32]bool{}}
	done := make(chan struct{}, 2)
	go func() {
		_ = mongoRelayClient(cr, &first, up.conn, cw, hellos, c)
		up.conn.Close()
		client.Close()
		done <- struct{}{}
	}()
	go func() {
		_ = mongoRelayServer(up.r, cw, hellos)
		up.conn.Close()
		client.Close()
		done <- struct{}{}
	}()
	<-done
	<-done
	return nil
}

// --- the database side ---

type mongoConn struct {
	conn  net.Conn
	r     *bufio.Reader
	id    int32
	mechs []string // saslSupportedMechs from the first hello
}

type mongoServerError struct {
	code int32
	msg  string
}

func (e *mongoServerError) Error() string { return "the database refused: " + e.msg }

// mongoConnect connects to the primary (the first host that answers, if
// none says it is) and signs in.
func mongoConnect(ctx context.Context, mt mongoTarget, meta *bsonElem, c Config) (*mongoConn, error) {
	hello := bsonDoc{bInt32("hello", 1), bStr("$db", "admin")}
	if meta != nil {
		hello = append(hello, *meta)
	}
	if mt.user != "" {
		hello = append(hello, bStr("saslSupportedMechs", mt.authSource+"."+mt.user))
	}

	var chosen, fallback *mongoConn
	var firstErr error
	tried := map[string]bool{}
	queue := slices.Clone(mt.hosts)
	for i := 0; i < len(queue) && chosen == nil; i++ {
		h := queue[i]
		if tried[h] {
			continue
		}
		tried[h] = true
		mc, reply, err := mongoProbe(ctx, h, mt, hello, c)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if mt.direct || reply.get("isWritablePrimary").truthy() || reply.get("ismaster").truthy() {
			chosen = mc
			break
		}
		// A secondary names the primary: try it next.
		if p := reply.get("primary").str(); p != "" && !tried[p] && len(queue) < 16 {
			queue = append(queue, p)
		}
		if fallback == nil {
			fallback = mc
		} else {
			mc.conn.Close()
		}
	}
	if chosen == nil {
		chosen, fallback = fallback, nil
	}
	if fallback != nil {
		fallback.conn.Close()
	}
	if chosen == nil {
		if firstErr == nil {
			firstErr = errors.New("no host to connect to")
		}
		return nil, firstErr
	}
	if mt.user != "" {
		if err := mongoAuth(chosen, mt); err != nil {
			chosen.conn.Close()
			return nil, err
		}
	}
	_ = chosen.conn.SetDeadline(time.Time{})
	return chosen, nil
}

// mongoProbe connects to one host and sends hello.
func mongoProbe(ctx context.Context, hostport string, mt mongoTarget, hello bsonDoc, c Config) (*mongoConn, bsonDoc, error) {
	conn, err := c.Dial(ctx, "tcp", hostport)
	if err != nil {
		return nil, nil, err
	}
	if mt.tls != tlsDisable {
		host, _, _ := net.SplitHostPort(hostport)
		if conn, err = tlsHandshake(ctx, conn, mt.tls.config(host, c.RootCAs)); err != nil {
			return nil, nil, err
		}
	}
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	mc := &mongoConn{conn: conn, r: bufio.NewReader(conn)}
	reply, err := mc.command(hello)
	if err == nil {
		err = mongoOK(reply)
	}
	if err != nil {
		conn.Close()
		return nil, nil, err
	}
	for _, e := range reply.get("saslSupportedMechs").doc() {
		mc.mechs = append(mc.mechs, e.str())
	}
	return mc, reply, nil
}

// mongoAuth signs in with SCRAM: saslStart, then saslContinue until done.
func mongoAuth(mc *mongoConn, mt mongoTarget) error {
	mech := mt.mechanism
	if mech == "" {
		mech = "SCRAM-SHA-256"
		if slices.Contains(mc.mechs, "SCRAM-SHA-1") && !slices.Contains(mc.mechs, "SCRAM-SHA-256") {
			mech = "SCRAM-SHA-1"
		}
	}
	var sc *scram
	if mech == "SCRAM-SHA-1" {
		sum := md5.Sum([]byte(mt.user + ":mongo:" + mt.password))
		sc = newSCRAM("SHA-1", mt.user, hex.EncodeToString(sum[:]))
	} else {
		sc = newSCRAM("SHA-256", mt.user, mt.password)
	}
	db := bStr("$db", mt.authSource)
	reply, err := mc.command(bsonDoc{
		bInt32("saslStart", 1), bStr("mechanism", mech), bBin("payload", sc.first()),
		bInt32("autoAuthorize", 1), bDoc("options", bsonDoc{bBool("skipEmptyExchange", true)}), db,
	})
	if err == nil {
		err = mongoOK(reply)
	}
	if err != nil {
		return err
	}
	final, err := sc.final(reply.get("payload").bin())
	if err != nil {
		return err
	}
	conv := reply.get("conversationId")
	if reply, err = mc.command(bsonDoc{bInt32("saslContinue", 1), conv, bBin("payload", final), db}); err == nil {
		err = mongoOK(reply)
	}
	if err != nil {
		return err
	}
	if err := sc.verify(reply.get("payload").bin()); err != nil {
		return err
	}
	for i := 0; !reply.get("done").truthy(); i++ {
		if i == 2 {
			return errors.New("the database's sign-in didn't finish")
		}
		if reply, err = mc.command(bsonDoc{bInt32("saslContinue", 1), conv, bBin("payload", nil), db}); err == nil {
			err = mongoOK(reply)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// command sends doc as an OP_MSG and reads the reply's body.
func (mc *mongoConn) command(doc bsonDoc) (bsonDoc, error) {
	mc.id++
	m := mongoMsg{requestID: mc.id, opCode: opMsg, body: opMessage{body: doc}.encode()}
	if _, err := mc.conn.Write(m.bytes()); err != nil {
		return nil, err
	}
	reply, err := mongoReadMsg(mc.r)
	if err != nil {
		return nil, err
	}
	if reply.opCode != opMsg || reply.responseTo != mc.id {
		return nil, fmt.Errorf("%w: unexpected reply (opcode %d)", ErrProtocol, reply.opCode)
	}
	om, err := parseOpMsg(reply.body)
	if err != nil {
		return nil, err
	}
	return om.body, nil
}

func mongoOK(reply bsonDoc) error {
	if reply.get("ok").truthy() {
		return nil
	}
	msg := reply.get("errmsg").str()
	if msg == "" {
		msg = "unknown error"
	}
	if name := reply.get("codeName").str(); name != "" {
		msg += " (" + name + ")"
	}
	code := int32(8) // UnknownError
	if f, ok := reply.get("code").number(); ok {
		code = int32(f)
	}
	return &mongoServerError{code: code, msg: msg}
}

// --- relaying ---

// mongoWriter writes whole messages to the client from both directions.
type mongoWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (w *mongoWriter) write(b []byte) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	_, err := w.w.Write(b)
	return err
}

func (w *mongoWriter) copy(hdr []byte, r io.Reader, n int64) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if _, err := w.w.Write(hdr); err != nil {
		return err
	}
	_, err := io.CopyN(w.w, r, n)
	return err
}

// mongoHellos are the request IDs whose replies are hello replies.
type mongoHellos struct {
	mu  sync.Mutex
	ids map[int32]bool
}

func (h *mongoHellos) add(id int32) {
	h.mu.Lock()
	h.ids[id] = true
	h.mu.Unlock()
}

func (h *mongoHellos) take(id int32) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	ok := h.ids[id]
	delete(h.ids, id)
	return ok
}

var mongoAuthCommands = map[string]bool{"saslstart": true, "saslcontinue": true, "authenticate": true}

// mongoQuiet are the commands not logged: drivers send them on their own.
var mongoQuiet = map[string]bool{"hello": true, "ismaster": true, "ping": true, "endsessions": true, "buildinfo": true, "getparameter": true, "atlasversion": true, "getlog": true, "connectionstatus": true}

func isHello(cmd string) bool {
	cmd = strings.ToLower(cmd)
	return cmd == "hello" || cmd == "ismaster"
}

// Fields taken out of the driver's hello and of the database's replies.
var (
	mongoHelloRequestDrop = []string{"speculativeAuthenticate", "saslSupportedMechs", "compression", "client"}
	mongoHelloReplyDrop   = []string{"speculativeAuthenticate", "saslSupportedMechs", "compression"}
)

const mongoSignInRefusal = "keystub: sign-in is done by Keystub; drop the credentials from the URL"

// mongoRelayClient passes the driver's messages to the database, starting
// with first, which was already read.
func mongoRelayClient(r *bufio.Reader, first *mongoMsg, up net.Conn, cw *mongoWriter, hellos *mongoHellos, c Config) error {
	for {
		var m mongoMsg
		if first != nil {
			m, first = *first, nil
		} else {
			var err error
			if m, err = mongoReadMsg(r); err != nil {
				return err
			}
		}
		switch m.opCode {
		case opMsg:
			om, err := parseOpMsg(m.body)
			if err != nil {
				return err
			}
			cmd := ""
			if len(om.body) > 0 {
				cmd = om.body[0].key
			}
			lower := strings.ToLower(cmd)
			switch {
			case mongoAuthCommands[lower]:
				if om.flags&msgMoreToCome == 0 {
					if err := cw.write(mongoErrorMsg(m.requestID, mongoSignInRefusal, 18)); err != nil {
						return err
					}
				}
				continue
			case isHello(cmd):
				om.body = om.body.without(mongoHelloRequestDrop...)
				m.body = om.encode()
				hellos.add(m.requestID)
			case !mongoQuiet[lower]:
				c.log("command", mongoSummary(om))
			}
		case opQuery:
			q, err := parseOpQuery(m.body)
			if err != nil {
				return err
			}
			if !isHello(q.command()) {
				if err := cw.write(mongoErrorReply(m.requestID, "keystub: OP_QUERY carries only hello; use a driver that speaks OP_MSG", 352)); err != nil {
					return err
				}
				continue
			}
			q.doc = q.doc.without(mongoHelloRequestDrop...)
			m.body = q.encode()
			hellos.add(m.requestID)
		case opCompressed:
			return fmt.Errorf("%w: the driver sent a compressed message, which Keystub doesn't pass on", ErrProtocol)
		default:
			return fmt.Errorf("%w: opcode %d isn't passed on", ErrProtocol, m.opCode)
		}
		if _, err := up.Write(m.bytes()); err != nil {
			return err
		}
	}
}

// mongoRelayServer passes the database's messages to the driver, rewriting
// hello replies.
func mongoRelayServer(r *bufio.Reader, cw *mongoWriter, hellos *mongoHellos) error {
	for {
		hdr, n, err := mongoReadHeader(r)
		if err != nil {
			return err
		}
		requestID, responseTo := int32(le.Uint32(hdr[4:])), int32(le.Uint32(hdr[8:]))
		if !hellos.take(responseTo) {
			if err := cw.copy(hdr[:], r, int64(n-16)); err != nil {
				return err
			}
			continue
		}
		body := make([]byte, n-16)
		if _, err := io.ReadFull(r, body); err != nil {
			return err
		}
		m := mongoMsg{requestID: requestID, responseTo: responseTo, opCode: int32(le.Uint32(hdr[12:])), body: body}
		switch m.opCode {
		case opMsg:
			om, err := parseOpMsg(body)
			if err != nil {
				return err
			}
			if om.flags&msgMoreToCome != 0 { // a streamed hello: more replies follow
				hellos.add(requestID)
			}
			om.body = om.body.without(mongoHelloReplyDrop...)
			m.body = om.encode()
		case opReply:
			rep, err := parseOpReply(body)
			if err != nil {
				return err
			}
			if len(rep.docs) > 0 {
				rep.docs[0] = rep.docs[0].without(mongoHelloReplyDrop...)
			}
			m.body = rep.encode()
		}
		if err := cw.write(m.bytes()); err != nil {
			return err
		}
	}
}

// mongoSummary is a command as logged: its name, its collection if it names
// one, and the rest of the document, less the driver's own fields.
func mongoSummary(om opMessage) string {
	if len(om.body) == 0 {
		return "(empty)"
	}
	var w strings.Builder
	w.WriteString(om.body[0].key)
	if coll := om.body[0].str(); coll != "" {
		w.WriteString(" " + coll)
	}
	var rest bsonDoc
	for _, e := range om.body[1:] {
		if !strings.HasPrefix(e.key, "$") && e.key != "lsid" {
			rest = append(rest, e)
		}
	}
	for _, s := range om.seqs {
		var docs []bsonElem
		for b := s.docs; len(b) > 0; {
			_, n, err := bsonRead(b)
			if err != nil {
				break
			}
			docs = append(docs, bsonElem{typ: btDocument, val: b[:n]})
			b = b[n:]
		}
		rest = append(rest, bArray(s.id, docs...))
	}
	if len(rest) > 0 {
		w.WriteString(" ")
		bsonJSON(&w, rest, false, MaxText)
	}
	return w.String()
}

// mongoRefuse answers the driver's first message with an error, if it
// expects an answer.
func mongoRefuse(cw *mongoWriter, m mongoMsg, msg string, code int32) {
	switch m.opCode {
	case opMsg:
		if om, err := parseOpMsg(m.body); err == nil && om.flags&msgMoreToCome == 0 {
			_ = cw.write(mongoErrorMsg(m.requestID, msg, code))
		}
	case opQuery:
		_ = cw.write(mongoErrorReply(m.requestID, msg, code))
	}
}

func mongoErrorDoc(msg string, code int32) bsonDoc {
	name := map[int32]string{6: "HostUnreachable", 18: "AuthenticationFailed", 352: "UnsupportedOpQueryCommand"}[code]
	d := bsonDoc{bDouble("ok", 0), bStr("errmsg", msg), bInt32("code", code)}
	if name != "" {
		d = append(d, bStr("codeName", name))
	}
	return d
}

var mongoNextID atomic.Int32

func mongoErrorMsg(responseTo int32, msg string, code int32) []byte {
	m := mongoMsg{requestID: mongoNextID.Add(1), responseTo: responseTo, opCode: opMsg,
		body: opMessage{body: mongoErrorDoc(msg, code)}.encode()}
	return m.bytes()
}

func mongoErrorReply(responseTo int32, msg string, code int32) []byte {
	m := mongoMsg{requestID: mongoNextID.Add(1), responseTo: responseTo, opCode: opReply,
		body: opReplyMsg{docs: []bsonDoc{mongoErrorDoc(msg, code)}}.encode()}
	return m.bytes()
}

// --- messages ---

type mongoMsg struct {
	requestID, responseTo, opCode int32
	body                          []byte // after the header
}

func mongoReadHeader(r io.Reader) ([16]byte, int, error) {
	var hdr [16]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return hdr, 0, err
	}
	n := int(int32(le.Uint32(hdr[:])))
	if n < 16 || n > mongoMaxMessage {
		return hdr, 0, fmt.Errorf("%w: a message of %d bytes", ErrProtocol, n)
	}
	return hdr, n, nil
}

func mongoReadMsg(r io.Reader) (mongoMsg, error) {
	hdr, n, err := mongoReadHeader(r)
	if err != nil {
		return mongoMsg{}, err
	}
	m := mongoMsg{
		requestID:  int32(le.Uint32(hdr[4:])),
		responseTo: int32(le.Uint32(hdr[8:])),
		opCode:     int32(le.Uint32(hdr[12:])),
		body:       make([]byte, n-16),
	}
	if _, err := io.ReadFull(r, m.body); err != nil {
		return mongoMsg{}, err
	}
	return m, nil
}

func (m mongoMsg) bytes() []byte {
	b := le.AppendUint32(nil, uint32(16+len(m.body)))
	b = le.AppendUint32(b, uint32(m.requestID))
	b = le.AppendUint32(b, uint32(m.responseTo))
	b = le.AppendUint32(b, uint32(m.opCode))
	return append(b, m.body...)
}

// mongoCommandOf is a message's command name and document, for OP_MSG and
// OP_QUERY.
func mongoCommandOf(m mongoMsg) (string, bsonDoc) {
	switch m.opCode {
	case opMsg:
		if om, err := parseOpMsg(m.body); err == nil && len(om.body) > 0 {
			return om.body[0].key, om.body
		}
	case opQuery:
		if q, err := parseOpQuery(m.body); err == nil {
			return q.command(), q.doc
		}
	}
	return "", nil
}

// opMessage is an OP_MSG: the body section and any document sequences.
type opMessage struct {
	flags uint32
	body  bsonDoc
	seqs  []opMsgSeq
}

type opMsgSeq struct {
	id   string
	docs []byte // the documents, back to back
}

func parseOpMsg(b []byte) (opMessage, error) {
	var m opMessage
	if len(b) < 5 {
		return m, ErrProtocol
	}
	m.flags = le.Uint32(b)
	b = b[4:]
	if m.flags&msgChecksum != 0 {
		if len(b) < 4 {
			return m, ErrProtocol
		}
		b = b[:len(b)-4]
	}
	seenBody := false
	for len(b) > 0 {
		kind := b[0]
		b = b[1:]
		switch kind {
		case 0:
			d, n, err := bsonRead(b)
			if err != nil {
				return m, err
			}
			if seenBody {
				return m, fmt.Errorf("%w: OP_MSG with two body sections", ErrProtocol)
			}
			m.body, seenBody = d, true
			b = b[n:]
		case 1:
			if len(b) < 4 {
				return m, ErrProtocol
			}
			n := int(int32(le.Uint32(b)))
			if n < 5 || n > len(b) {
				return m, ErrProtocol
			}
			id, docs, ok := pgCut(b[4:n])
			if !ok {
				return m, ErrProtocol
			}
			m.seqs = append(m.seqs, opMsgSeq{id: id, docs: docs})
			b = b[n:]
		default:
			return m, fmt.Errorf("%w: OP_MSG section kind %d", ErrProtocol, kind)
		}
	}
	if !seenBody {
		return m, fmt.Errorf("%w: OP_MSG without a body section", ErrProtocol)
	}
	return m, nil
}

// encode writes the message without a checksum (its flag cleared).
func (m opMessage) encode() []byte {
	b := le.AppendUint32(nil, m.flags&^msgChecksum)
	b = append(append(b, 0), m.body.encode()...)
	for _, s := range m.seqs {
		b = append(b, 1)
		b = le.AppendUint32(b, uint32(4+len(s.id)+1+len(s.docs)))
		b = append(append(append(b, s.id...), 0), s.docs...)
	}
	return b
}

// opQueryMsg is a legacy OP_QUERY; drivers send hello in one before they
// know the server speaks OP_MSG.
type opQueryMsg struct {
	head []byte // flags, collection name, skip, limit
	doc  bsonDoc
	tail []byte // a field selector, if any
}

func parseOpQuery(b []byte) (opQueryMsg, error) {
	var q opQueryMsg
	if len(b) < 4 {
		return q, ErrProtocol
	}
	_, rest, ok := pgCut(b[4:])
	if !ok || len(rest) < 8 {
		return q, ErrProtocol
	}
	start := len(b) - len(rest) + 8
	d, n, err := bsonRead(b[start:])
	if err != nil {
		return q, err
	}
	q.head, q.doc, q.tail = b[:start], d, b[start+n:]
	// {$query: {...}, $readPreference: ...}: the command is the inner one.
	if len(d) > 0 && (d[0].key == "$query" || d[0].key == "query") && d[0].typ == btDocument {
		q.doc = d[0].doc()
	}
	return q, nil
}

func (q opQueryMsg) command() string {
	if len(q.doc) == 0 {
		return ""
	}
	return q.doc[0].key
}

func (q opQueryMsg) encode() []byte {
	b := append(slices.Clone(q.head), q.doc.encode()...)
	return append(b, q.tail...)
}

// opReplyMsg is a legacy OP_REPLY.
type opReplyMsg struct {
	head []byte // flags, cursor ID, starting from (number returned is counted)
	docs []bsonDoc
}

func parseOpReply(b []byte) (opReplyMsg, error) {
	var r opReplyMsg
	if len(b) < 20 {
		return r, ErrProtocol
	}
	r.head = b[:16]
	for rest := b[20:]; len(rest) > 0; {
		d, n, err := bsonRead(rest)
		if err != nil {
			return r, err
		}
		r.docs = append(r.docs, d)
		rest = rest[n:]
	}
	return r, nil
}

func (r opReplyMsg) encode() []byte {
	b := slices.Clone(r.head)
	if b == nil {
		b = make([]byte, 16)
	}
	b = le.AppendUint32(b, uint32(len(r.docs)))
	for _, d := range r.docs {
		b = append(b, d.encode()...)
	}
	return b
}
