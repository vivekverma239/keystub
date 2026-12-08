package dbproxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"
)

// MySQL: https://dev.mysql.com/doc/dev/mysql-server/latest/page_protocol_connection_phase.html

// Capability flags.
const (
	myLongPassword     = 1 << 0
	myFoundRows        = 1 << 1
	myLongFlag         = 1 << 2
	myConnectWithDB    = 1 << 3
	myNoSchema         = 1 << 4
	myCompress         = 1 << 5
	myODBC             = 1 << 6
	myLocalFiles       = 1 << 7
	myIgnoreSpace      = 1 << 8
	myProtocol41       = 1 << 9
	myInteractive      = 1 << 10
	mySSL              = 1 << 11
	myIgnoreSigpipe    = 1 << 12
	myTransactions     = 1 << 13
	mySecureConnection = 1 << 15
	myMultiStatements  = 1 << 16
	myMultiResults     = 1 << 17
	myPSMultiResults   = 1 << 18
	myPluginAuth       = 1 << 19
	myConnectAttrs     = 1 << 20
	myPluginAuthLenenc = 1 << 21
	mySessionTrack     = 1 << 23
	myDeprecateEOF     = 1 << 24
	myOptionalMetadata = 1 << 25
)

// myPassable are the flags the client and the database may agree on.
// Left out: SSL (the tunnel is encrypted), COMPRESS and ZSTD (the relay
// reads plain packets), LOCAL_FILES (no LOAD DATA LOCAL), QUERY_ATTRIBUTES
// (COM_QUERY would carry them before the statement), expired passwords,
// multi-factor auth.
const myPassable = myLongPassword | myFoundRows | myLongFlag | myConnectWithDB |
	myNoSchema | myODBC | myIgnoreSpace | myProtocol41 | myInteractive |
	myIgnoreSigpipe | myTransactions | mySecureConnection | myMultiStatements |
	myMultiResults | myPSMultiResults | myPluginAuth | myConnectAttrs |
	myPluginAuthLenenc | mySessionTrack | myDeprecateEOF | myOptionalMetadata

// Commands.
const (
	myComQuit        = 0x01
	myComInitDB      = 0x02
	myComQuery       = 0x03
	myComChangeUser  = 0x11
	myComBinlogDump  = 0x12
	myComRegister    = 0x15
	myComStmtPrepare = 0x16
	myComBinlogGTID  = 0x1e
)

const (
	myMaxPacket     = 0xffffff
	myNativePlugin  = "mysql_native_password"
	myCachingPlugin = "caching_sha2_password"
)

// myTarget is a parsed mysql:// connection string.
type myTarget struct {
	host, port, user, password, database string
	tls                                  tlsMode
	// getPublicKey (get-server-public-key=true or
	// allowPublicKeyRetrieval=true) lets caching_sha2_password's full
	// authentication without TLS fetch the server's RSA key unverified.
	getPublicKey bool
}

// parseMySQLURL reads mysql://user:pass@host:port/db?ssl-mode=….
func parseMySQLURL(raw string) (myTarget, error) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "mysql" && u.Scheme != "mariadb") {
		return myTarget{}, errors.New("dbproxy: not a mysql:// connection string")
	}
	t := myTarget{port: "3306", tls: tlsPrefer}
	if h, p, err := net.SplitHostPort(u.Host); err == nil {
		t.host, t.port = h, p
	} else {
		t.host = strings.Trim(u.Host, "[]")
	}
	if t.host == "" {
		return myTarget{}, errors.New("dbproxy: the connection string has no host (a Unix socket can't be reached)")
	}
	if u.User != nil {
		t.user = u.User.Username()
		t.password, _ = u.User.Password()
	}
	if t.user == "" {
		return myTarget{}, errors.New("dbproxy: the connection string has no user")
	}
	t.database = strings.TrimPrefix(u.Path, "/")
	q := u.Query()
	mode, name := "", ""
	for _, k := range []string{"ssl-mode", "sslmode", "tls"} {
		if q.Has(k) {
			mode, name = q.Get(k), k
			break
		}
	}
	switch strings.ToLower(mode) {
	case "disabled", "false":
		t.tls = tlsDisable
	case "", "preferred":
		t.tls = tlsPrefer
	case "required", "true", "skip-verify":
		t.tls = tlsRequire
	case "verify_ca":
		t.tls = tlsVerifyCA
	case "verify_identity":
		t.tls = tlsVerifyFull
	default:
		return myTarget{}, fmt.Errorf("dbproxy: %s %q isn't one Keystub knows", name, mode)
	}
	for _, k := range []string{"get-server-public-key", "allowPublicKeyRetrieval"} {
		if strings.EqualFold(q.Get(k), "true") {
			t.getPublicKey = true
		}
	}
	return t, nil
}

// myGreeting is the parts of a server's Initial Handshake the proxy uses.
type myGreeting struct {
	version  string
	connID   uint32
	caps     uint32
	charset  byte
	status   uint16
	scramble []byte
	plugin   string
}

// myHello is the parts of a client's HandshakeResponse41 the proxy uses.
type myHello struct {
	caps      uint32
	maxPacket uint32
	charset   byte
	database  string
	attrs     []byte // the length-prefixed attributes, as sent
	seq       byte
}

func serveMySQL(ctx context.Context, client net.Conn, t Target, c Config) error {
	mt, err := parseMySQLURL(t.URL)
	if err != nil {
		return err
	}
	cr := bufio.NewReader(client)
	_ = client.SetDeadline(time.Now().Add(30 * time.Second))

	// The database first: the client is offered what it offers.
	up, ur, g, err := myDial(ctx, mt, c)
	if err != nil {
		var se *myServerError
		if errors.As(err, &se) {
			_ = myWrite(client, 0, se.payload)
		} else {
			myErr(client, 0, 2003, "HY000", "keystub: couldn't reach the database: "+err.Error())
		}
		return err
	}
	ok := false
	defer func() {
		if !ok {
			up.Close()
		}
	}()

	offered := g.caps&myPassable | myProtocol41 | mySecureConnection | myPluginAuth
	if err := myWrite(client, 0, myGreetingPacket(g, offered)); err != nil {
		return err
	}
	seq, body, err := myRead(cr, 1<<20)
	if err != nil {
		return err
	}
	h, err := myParseHello(body)
	if err != nil {
		if errors.Is(err, errMySSL) {
			myErr(client, seq+1, 1043, "08S01", "keystub: TLS isn't used on this connection; the tunnel is already encrypted (use ssl-mode=DISABLED)")
		} else {
			myErr(client, seq+1, 1043, "08S01", "keystub: the handshake response isn't valid")
		}
		return err
	}
	h.seq = seq
	h.caps &= offered

	okPacket, err := mySignIn(ctx, up, ur, g, mt, h, c)
	if err != nil {
		var se *myServerError
		if errors.As(err, &se) {
			_ = myWrite(client, h.seq+1, se.payload) // the database's own refusal
		} else {
			myErr(client, h.seq+1, 1045, "28000", "keystub: couldn't sign in to the database: "+err.Error())
		}
		return err
	}
	// After TLS, up may be the TLS connection.
	up, ur = okPacket.conn, okPacket.r
	ok = true
	defer up.Close()

	// Signed in: the database's own OK, as the answer to the client's
	// handshake, which asked for no password.
	if err := myWrite(client, h.seq+1, okPacket.payload); err != nil {
		return err
	}
	_ = client.SetDeadline(time.Time{})

	cw := &lockedWriter{w: client}
	done := make(chan struct{}, 2)
	go func() {
		_ = myRelayClient(cr, up, cw, c)
		up.Close()
		client.Close()
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(cw, ur)
		up.Close()
		client.Close()
		done <- struct{}{}
	}()
	<-done
	<-done
	return nil
}

// myDial connects to the database and reads its greeting.
func myDial(ctx context.Context, mt myTarget, c Config) (net.Conn, *bufio.Reader, myGreeting, error) {
	conn, err := c.Dial(ctx, "tcp", net.JoinHostPort(mt.host, mt.port))
	if err != nil {
		return nil, nil, myGreeting{}, err
	}
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	r := bufio.NewReader(conn)
	_, body, err := myRead(r, 1<<20)
	if err == nil && len(body) > 0 && body[0] == 0xff {
		err = &myServerError{payload: body, msg: myErrorText(body)}
	}
	var g myGreeting
	if err == nil {
		g, err = myParseGreeting(body)
	}
	if err != nil {
		conn.Close()
		return nil, nil, myGreeting{}, err
	}
	if g.caps&myProtocol41 == 0 || g.caps&mySecureConnection == 0 {
		conn.Close()
		return nil, nil, myGreeting{}, errors.New("the database is too old (no 4.1 protocol)")
	}
	return conn, r, g, nil
}

type mySession struct {
	conn    net.Conn
	r       *bufio.Reader
	payload []byte // the database's OK packet
}

// mySignIn turns on TLS as the connection string asks and signs in with
// the real credentials.
func mySignIn(ctx context.Context, conn net.Conn, r *bufio.Reader, g myGreeting, mt myTarget, h myHello, c Config) (mySession, error) {
	database := mt.database
	if database == "" {
		database = h.database
	}
	caps := h.caps | myLongPassword | myProtocol41 | mySecureConnection | myPluginAuth
	caps |= g.caps & myPluginAuthLenenc
	caps &^= myConnectWithDB
	if database != "" {
		caps |= myConnectWithDB
	}
	if h.attrs == nil {
		caps &^= myConnectAttrs
	}
	charset := h.charset
	if charset == 0 {
		charset = g.charset
	}
	maxPacket := h.maxPacket
	if maxPacket == 0 {
		maxPacket = myMaxPacket + 1
	}

	var seq byte = 1
	if mt.tls != tlsDisable {
		switch {
		case g.caps&mySSL != 0:
			req := binary.LittleEndian.AppendUint32(nil, caps|mySSL)
			req = binary.LittleEndian.AppendUint32(req, maxPacket)
			req = append(req, charset)
			req = append(req, make([]byte, 23)...)
			if err := myWrite(conn, seq, req); err != nil {
				return mySession{}, err
			}
			seq++
			tc, err := tlsHandshake(ctx, conn, mt.tls.config(mt.host, c.RootCAs))
			if err != nil {
				return mySession{}, err
			}
			conn = tc
			_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
			r = bufio.NewReader(conn)
			caps |= mySSL
		case mt.tls != tlsPrefer:
			return mySession{}, errors.New("the database doesn't offer TLS, which the connection string requires")
		}
	}

	plugin, scramble := g.plugin, g.scramble
	askedKey := false
	if plugin != myNativePlugin && plugin != myCachingPlugin {
		plugin = myCachingPlugin // the server will ask to switch
	}
	auth := myScramble(plugin, mt.password, scramble)
	b := binary.LittleEndian.AppendUint32(nil, caps)
	b = binary.LittleEndian.AppendUint32(b, maxPacket)
	b = append(b, charset)
	b = append(b, make([]byte, 23)...)
	b = append(append(b, mt.user...), 0)
	if caps&myPluginAuthLenenc != 0 {
		b = myAppendLenenc(b, uint64(len(auth)))
	} else {
		b = append(b, byte(len(auth)))
	}
	b = append(b, auth...)
	if caps&myConnectWithDB != 0 {
		b = append(append(b, database...), 0)
	}
	b = append(append(b, plugin...), 0)
	if caps&myConnectAttrs != 0 {
		b = append(b, h.attrs...)
	}
	if err := myWrite(conn, seq, b); err != nil {
		return mySession{}, err
	}

	for {
		s, body, err := myRead(r, 1<<20)
		if err != nil {
			return mySession{}, err
		}
		if len(body) == 0 {
			return mySession{}, ErrProtocol
		}
		next := s + 1
		switch body[0] {
		case 0x00: // OK
			_ = conn.SetDeadline(time.Time{})
			return mySession{conn: conn, r: r, payload: body}, nil
		case 0xff:
			return mySession{}, &myServerError{payload: body, msg: myErrorText(body)}
		case 0xfe: // AuthSwitchRequest
			name, data, _ := bytes.Cut(body[1:], []byte{0})
			plugin = string(name)
			if plugin != myNativePlugin && plugin != myCachingPlugin {
				return mySession{}, fmt.Errorf("the database asks for a sign-in method Keystub doesn't speak (%s)", plugin)
			}
			scramble = bytes.TrimSuffix(data, []byte{0})
			err = myWrite(conn, next, myScramble(plugin, mt.password, scramble))
		case 0x01: // AuthMoreData
			if plugin != myCachingPlugin || len(body) < 2 {
				return mySession{}, ErrProtocol
			}
			switch {
			case len(body) == 2 && body[1] == 3: // fast auth worked; OK follows
			case len(body) == 2 && body[1] == 4: // full authentication
				// The password itself only to a server whose certificate
				// was checked; without TLS, encrypted to its RSA key if the
				// connection string allows fetching it.
				switch {
				case isTLS(conn) && (mt.tls == tlsVerifyCA || mt.tls == tlsVerifyFull):
					err = myWrite(conn, next, append([]byte(mt.password), 0))
				case isTLS(conn):
					return mySession{}, errMyFullAuthTLS
				case mt.getPublicKey:
					askedKey = true
					err = myWrite(conn, next, []byte{2}) // ask for the public key
				default:
					return mySession{}, errMyFullAuth
				}
			default: // the public key
				if !askedKey {
					return mySession{}, ErrProtocol
				}
				var enc []byte
				if enc, err = myEncryptPassword(body[1:], mt.password, scramble); err == nil {
					err = myWrite(conn, next, enc)
				}
			}
		default:
			return mySession{}, fmt.Errorf("%w: unexpected packet 0x%02x during sign-in", ErrProtocol, body[0])
		}
		if err != nil {
			return mySession{}, err
		}
	}
}

var (
	errMyFullAuthTLS = errors.New("the database asks for the password itself (caching_sha2_password full authentication) and its certificate isn't checked; use ssl-mode=VERIFY_IDENTITY so Keystub can check it's the real server")
	errMyFullAuth    = errors.New("the database asks for the password itself (caching_sha2_password full authentication) without TLS; use ssl-mode=VERIFY_IDENTITY so Keystub can check it's the real server, or add get-server-public-key=true (or allowPublicKeyRetrieval=true) to encrypt it to the server's RSA key")
)

// myScramble answers a plugin's challenge with the password.
func myScramble(plugin, password string, scramble []byte) []byte {
	if password == "" {
		return nil
	}
	if len(scramble) > 20 {
		scramble = scramble[:20]
	}
	if plugin == myNativePlugin {
		// SHA1(password) XOR SHA1(scramble + SHA1(SHA1(password)))
		p1 := sha1.Sum([]byte(password))
		p2 := sha1.Sum(p1[:])
		h := sha1.New()
		h.Write(scramble)
		h.Write(p2[:])
		out := h.Sum(nil)
		for i := range out {
			out[i] ^= p1[i]
		}
		return out
	}
	// SHA256(password) XOR SHA256(SHA256(SHA256(password)) + scramble)
	p1 := sha256.Sum256([]byte(password))
	p2 := sha256.Sum256(p1[:])
	h := sha256.New()
	h.Write(p2[:])
	h.Write(scramble)
	out := h.Sum(nil)
	for i := range out {
		out[i] ^= p1[i]
	}
	return out
}

// myEncryptPassword encrypts the password (with a NUL, XOR the scramble)
// to the server's RSA key, for full authentication without TLS.
func myEncryptPassword(keyPEM []byte, password string, scramble []byte) ([]byte, error) {
	block, _ := pem.Decode(keyPEM)
	if block == nil {
		return nil, errors.New("the database's public key isn't valid")
	}
	var pub *rsa.PublicKey
	if k, err := x509.ParsePKIXPublicKey(block.Bytes); err == nil {
		pub, _ = k.(*rsa.PublicKey)
	} else if k, err := x509.ParsePKCS1PublicKey(block.Bytes); err == nil {
		pub = k
	}
	if pub == nil || len(scramble) == 0 {
		return nil, errors.New("the database's public key isn't valid")
	}
	plain := append([]byte(password), 0)
	for i := range plain {
		plain[i] ^= scramble[i%len(scramble)]
	}
	return rsa.EncryptOAEP(sha1.New(), rand.Reader, pub, plain, nil)
}

// myRelayClient passes the client's packets to the database, logging
// statements. Replication and COM_CHANGE_USER are refused.
func myRelayClient(r *bufio.Reader, up net.Conn, client io.Writer, c Config) error {
	var hdr [4]byte
	continuing := false // the packets after a full one belong to it
	for {
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return err
		}
		size := int(hdr[0]) | int(hdr[1])<<8 | int(hdr[2])<<16
		first := !continuing
		continuing = size == myMaxPacket
		if !first || size == 0 {
			if _, err := up.Write(hdr[:]); err != nil {
				return err
			}
			if _, err := io.CopyN(up, r, int64(size)); err != nil {
				return err
			}
			continue
		}
		// Read the start of the command: enough to log it, no more.
		head := make([]byte, min(size, 1+MaxText+1))
		if _, err := io.ReadFull(r, head); err != nil {
			return err
		}
		switch head[0] {
		case myComQuery:
			c.log("query", string(head[1:]))
		case myComStmtPrepare:
			c.log("prepare", string(head[1:]))
		case myComInitDB:
			c.log("command", "USE "+string(head[1:]))
		case myComChangeUser, myComBinlogDump, myComBinlogGTID, myComRegister:
			if _, err := io.CopyN(io.Discard, r, int64(size-len(head))); err != nil {
				return err
			}
			continuing = false // a refused command's rest is dropped too
			if size == myMaxPacket {
				return ErrProtocol
			}
			myErr(client, hdr[3]+1, 1227, "42000", "keystub: changing user and replication aren't passed through")
			continue
		}
		if _, err := up.Write(append(hdr[:], head...)); err != nil {
			return err
		}
		if _, err := io.CopyN(up, r, int64(size-len(head))); err != nil {
			return err
		}
		if head[0] == myComQuit {
			return io.EOF
		}
	}
}

// --- packets ---

var errMySSL = errors.New("dbproxy: the client asked for TLS")

type myServerError struct {
	payload []byte
	msg     string
}

func (e *myServerError) Error() string { return "the database refused the sign-in: " + e.msg }

func myRead(r *bufio.Reader, max int) (byte, []byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	n := int(hdr[0]) | int(hdr[1])<<8 | int(hdr[2])<<16
	if n > max || n == myMaxPacket {
		return 0, nil, ErrProtocol
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return 0, nil, err
	}
	return hdr[3], body, nil
}

func myWrite(w io.Writer, seq byte, payload []byte) error {
	n := len(payload)
	_, err := w.Write(append([]byte{byte(n), byte(n >> 8), byte(n >> 16), seq}, payload...))
	return err
}

// myErr sends an ERR packet.
func myErr(w io.Writer, seq byte, code uint16, state, msg string) {
	b := binary.LittleEndian.AppendUint16([]byte{0xff}, code)
	b = append(append(append(b, '#'), state...), msg...)
	_ = myWrite(w, seq, b)
}

func myErrorText(body []byte) string {
	if len(body) < 3 {
		return "unknown error"
	}
	msg := body[3:]
	if len(msg) >= 6 && msg[0] == '#' {
		msg = msg[6:]
	}
	return string(msg)
}

func myParseGreeting(b []byte) (myGreeting, error) {
	var g myGreeting
	if len(b) < 1 || b[0] != 10 {
		return g, fmt.Errorf("%w: not a protocol 10 handshake", ErrProtocol)
	}
	version, rest, ok := bytes.Cut(b[1:], []byte{0})
	if !ok || len(rest) < 4+8+1+2 {
		return g, ErrProtocol
	}
	g.version = string(version)
	g.connID = binary.LittleEndian.Uint32(rest)
	g.scramble = append([]byte(nil), rest[4:12]...)
	rest = rest[13:]
	g.caps = uint32(binary.LittleEndian.Uint16(rest))
	rest = rest[2:]
	if len(rest) < 1+2+2+1+10 {
		return g, nil
	}
	g.charset = rest[0]
	g.status = binary.LittleEndian.Uint16(rest[1:])
	g.caps |= uint32(binary.LittleEndian.Uint16(rest[3:])) << 16
	authLen := int(rest[5])
	rest = rest[16:]
	if g.caps&mySecureConnection != 0 {
		n := max(13, authLen-8)
		if len(rest) < n {
			return g, ErrProtocol
		}
		g.scramble = append(g.scramble, bytes.TrimSuffix(rest[:n], []byte{0})...)
		rest = rest[n:]
	}
	if g.caps&myPluginAuth != 0 {
		name, _, _ := bytes.Cut(rest, []byte{0})
		g.plugin = string(name)
	}
	return g, nil
}

// myGreetingPacket is the proxy's own Initial Handshake: the database's
// version, connection ID and charset, a scramble of its own (the client's
// answer is ignored), and the agreed capabilities.
func myGreetingPacket(g myGreeting, caps uint32) []byte {
	scramble := make([]byte, 20)
	_, _ = rand.Read(scramble)
	for i, c := range scramble {
		scramble[i] = '!' + c%('~'-'!') // printable, never NUL
	}
	b := append([]byte{10}, g.version...)
	b = append(b, 0)
	b = binary.LittleEndian.AppendUint32(b, g.connID)
	b = append(append(b, scramble[:8]...), 0)
	b = binary.LittleEndian.AppendUint16(b, uint16(caps))
	b = append(b, g.charset)
	b = binary.LittleEndian.AppendUint16(b, g.status)
	b = binary.LittleEndian.AppendUint16(b, uint16(caps>>16))
	b = append(b, 21)
	b = append(b, make([]byte, 10)...)
	b = append(append(b, scramble[8:]...), 0)
	return append(append(b, myNativePlugin...), 0)
}

// myParseHello reads a HandshakeResponse41. Its auth data is ignored.
func myParseHello(b []byte) (myHello, error) {
	var h myHello
	if len(b) < 4 {
		return h, ErrProtocol
	}
	h.caps = binary.LittleEndian.Uint32(b)
	if h.caps&myProtocol41 == 0 {
		return h, fmt.Errorf("%w: the client doesn't speak the 4.1 protocol", ErrProtocol)
	}
	if len(b) < 32 {
		return h, ErrProtocol
	}
	if h.caps&mySSL != 0 {
		return h, errMySSL
	}
	h.maxPacket = binary.LittleEndian.Uint32(b[4:])
	h.charset = b[8]
	_, rest, ok := bytes.Cut(b[32:], []byte{0}) // the user, which the proxy replaces
	if !ok {
		return h, ErrProtocol
	}
	switch {
	case h.caps&myPluginAuthLenenc != 0:
		n, k := myReadLenenc(rest)
		if k == 0 || uint64(len(rest)-k) < n {
			return h, ErrProtocol
		}
		rest = rest[k+int(n):]
	case h.caps&mySecureConnection != 0:
		if len(rest) < 1 || len(rest) < 1+int(rest[0]) {
			return h, ErrProtocol
		}
		rest = rest[1+int(rest[0]):]
	default:
		if _, rest, ok = bytes.Cut(rest, []byte{0}); !ok {
			return h, ErrProtocol
		}
	}
	if h.caps&myConnectWithDB != 0 && len(rest) > 0 {
		db, r, _ := bytes.Cut(rest, []byte{0})
		h.database, rest = string(db), r
	}
	if h.caps&myPluginAuth != 0 && len(rest) > 0 {
		_, rest, _ = bytes.Cut(rest, []byte{0})
	}
	if h.caps&myConnectAttrs != 0 && len(rest) > 0 {
		n, k := myReadLenenc(rest)
		if k == 0 || uint64(len(rest)-k) < n {
			return h, ErrProtocol
		}
		h.attrs = append([]byte(nil), rest[:k+int(n)]...)
	}
	return h, nil
}

// myReadLenenc reads a length-encoded integer: its value and size (0 if
// it isn't one).
func myReadLenenc(b []byte) (uint64, int) {
	if len(b) == 0 {
		return 0, 0
	}
	switch c := b[0]; {
	case c < 0xfb:
		return uint64(c), 1
	case c == 0xfc && len(b) >= 3:
		return uint64(binary.LittleEndian.Uint16(b[1:])), 3
	case c == 0xfd && len(b) >= 4:
		return uint64(b[1]) | uint64(b[2])<<8 | uint64(b[3])<<16, 4
	case c == 0xfe && len(b) >= 9:
		return binary.LittleEndian.Uint64(b[1:]), 9
	}
	return 0, 0
}

func myAppendLenenc(b []byte, n uint64) []byte {
	switch {
	case n < 0xfb:
		return append(b, byte(n))
	case n < 1<<16:
		return binary.LittleEndian.AppendUint16(append(b, 0xfc), uint16(n))
	case n < 1<<24:
		return append(b, 0xfd, byte(n), byte(n>>8), byte(n>>16))
	}
	return binary.LittleEndian.AppendUint64(append(b, 0xfe), n)
}

// lockedWriter lets the relay's two directions both write to the client.
type lockedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}
