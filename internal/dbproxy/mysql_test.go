package dbproxy

import (
	"bufio"
	"encoding/binary"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestParseMySQLURL(t *testing.T) {
	mt, err := parseMySQLURL("mysql://app:s%40cret@db.example.com:3307/main?ssl-mode=VERIFY_IDENTITY")
	if err != nil {
		t.Fatal(err)
	}
	if mt.host != "db.example.com" || mt.port != "3307" || mt.user != "app" || mt.password != "s@cret" || mt.database != "main" || mt.tls != tlsVerifyFull {
		t.Fatalf("parsed %+v", mt)
	}
	if mt, _ := parseMySQLURL("mysql://u@h"); mt.tls != tlsPrefer || mt.port != "3306" || mt.database != "" {
		t.Fatalf("defaults: %+v", mt)
	}
	for q, want := range map[string]tlsMode{
		"ssl-mode=disabled": tlsDisable, "sslmode=DISABLED": tlsDisable, "tls=false": tlsDisable,
		"ssl-mode=preferred": tlsPrefer, "tls=": tlsPrefer,
		"ssl-mode=required": tlsRequire, "tls=true": tlsRequire, "tls=skip-verify": tlsRequire,
		"ssl-mode=verify_ca": tlsVerifyCA, "sslmode=verify_identity": tlsVerifyFull,
	} {
		mt, err := parseMySQLURL("mysql://u:p@h/d?" + q)
		if err != nil || mt.tls != want {
			t.Errorf("%s: %v %v", q, mt.tls, err)
		}
	}
	for q, want := range map[string]bool{"": false, "get-server-public-key=true": true, "allowPublicKeyRetrieval=true": true, "get-server-public-key=false": false} {
		if mt, _ := parseMySQLURL("mysql://u:p@h/d?" + q); mt.getPublicKey != want {
			t.Errorf("%s: getPublicKey %v", q, mt.getPublicKey)
		}
	}
	for _, bad := range []string{"postgres://u@h/d", "mysql://u@/d", "mysql://h/d", "mysql://u@h/d?ssl-mode=bogus", "mysql://u@h/d?tls=custom"} {
		if _, err := parseMySQLURL(bad); err == nil {
			t.Errorf("%q parsed", bad)
		}
	}
}

func TestMySQLLive(t *testing.T) {
	target := os.Getenv("KEYSTUB_TEST_MYSQL")
	if target == "" {
		t.Skip("KEYSTUB_TEST_MYSQL isn't set")
	}
	// Without TLS first, with the server's RSA key: that caches the
	// user's hash, so the (unverified) TLS sign-in after it takes the fast
	// path. Full authentication over unverified TLS is refused.
	mysqlQuery(t, withQuery(target, "ssl-mode=disabled&get-server-public-key=true"))
	mysqlQuery(t, target)
}

func withQuery(target, q string) string {
	if strings.Contains(target, "?") {
		return target + "&" + q
	}
	return target + "?" + q
}

// TestMySQLLiveNoTLS signs in without TLS: caching_sha2_password's full
// authentication then encrypts the password to the server's RSA key (when
// the server hasn't cached the user's hash yet).
func TestMySQLLiveNoTLS(t *testing.T) {
	target := os.Getenv("KEYSTUB_TEST_MYSQL")
	if target == "" {
		t.Skip("KEYSTUB_TEST_MYSQL isn't set")
	}
	mysqlQuery(t, withQuery(target, "ssl-mode=disabled&get-server-public-key=true"))
}

func mysqlQuery(t *testing.T, target string) {
	var mu sync.Mutex
	var logged []Statement
	addr := serveOnce(t, Target{Protocol: MySQL, URL: target}, Config{Log: func(s Statement) {
		mu.Lock()
		logged = append(logged, s)
		mu.Unlock()
	}})
	conn, r, caps := mysqlHello(t, addr)
	defer conn.Close()
	_, body, err := myRead(r, 1<<20)
	if err != nil || len(body) == 0 || body[0] != 0 {
		t.Fatalf("sign-in answered %q %v", body, err)
	}

	_ = myWrite(conn, 0, append([]byte{myComInitDB}, "main"...))
	if _, body, _ := myRead(r, 1<<20); len(body) == 0 || body[0] != 0 {
		t.Fatalf("USE answered %q", body)
	}
	_ = myWrite(conn, 0, append([]byte{myComQuery}, "SELECT 41+1"...))
	_, body, err = myRead(r, 1<<20)
	if err != nil || len(body) != 1 || body[0] != 1 {
		t.Fatalf("column count %q %v", body, err)
	}
	_, _, _ = myRead(r, 1<<20) // the column definition
	if caps&myDeprecateEOF == 0 {
		_, _, _ = myRead(r, 1<<20) // EOF
	}
	_, body, err = myRead(r, 1<<20)
	if err != nil || len(body) < 1 || string(body[1:1+int(body[0])]) != "42" {
		t.Fatalf("row %q %v", body, err)
	}
	_, body, _ = myRead(r, 1<<20)
	if len(body) == 0 || body[0] != 0xfe {
		t.Fatalf("end of rows %q", body)
	}
	_ = myWrite(conn, 0, []byte{myComQuit})

	time.Sleep(50 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	if len(logged) != 2 || logged[0].Kind != "command" || logged[0].Text != "USE main" || logged[1].Kind != "query" || logged[1].Text != "SELECT 41+1" {
		t.Fatalf("logged %+v", logged)
	}
}

func TestMySQLWrongPassword(t *testing.T) {
	target := os.Getenv("KEYSTUB_TEST_MYSQL")
	if target == "" {
		t.Skip("KEYSTUB_TEST_MYSQL isn't set")
	}
	mt, _ := parseMySQLURL(target)
	bad := strings.Replace(target, ":"+mt.password+"@", ":wrong@", 1)
	// A wrong password always takes full authentication: without TLS,
	// with the server's key, to reach the database's own refusal.
	bad = withQuery(bad, "ssl-mode=disabled&get-server-public-key=true")
	addr := serveOnce(t, Target{Protocol: MySQL, URL: bad}, Config{})
	conn, r, _ := mysqlHello(t, addr)
	defer conn.Close()
	seq, body, err := myRead(r, 1<<20)
	if err != nil || len(body) == 0 || body[0] != 0xff || seq != 2 {
		t.Fatalf("got seq %d %q %v", seq, body, err)
	}
	if !strings.Contains(myErrorText(body), "Access denied") {
		t.Fatalf("error %q", myErrorText(body))
	}
}

func TestMySQLRefusesTLS(t *testing.T) {
	target := os.Getenv("KEYSTUB_TEST_MYSQL")
	if target == "" {
		t.Skip("KEYSTUB_TEST_MYSQL isn't set")
	}
	addr := serveOnce(t, Target{Protocol: MySQL, URL: target}, Config{})
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	r := bufio.NewReader(conn)
	_, g, err := myRead(r, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if gr, _ := myParseGreeting(g); gr.caps&mySSL != 0 {
		t.Fatal("the proxy offered TLS")
	}
	req := binary.LittleEndian.AppendUint32(nil, myProtocol41|mySecureConnection|mySSL)
	req = append(binary.LittleEndian.AppendUint32(req, 1<<24), 45)
	_ = myWrite(conn, 1, append(req, make([]byte, 23)...))
	if _, body, _ := myRead(r, 1<<20); len(body) == 0 || body[0] != 0xff {
		t.Fatalf("got %q", body)
	}
}

// mysqlHello reads the proxy's greeting and answers it as a client with
// no password would. It returns the agreed capabilities.
func mysqlHello(t *testing.T, addr string) (net.Conn, *bufio.Reader, uint32) {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	r := bufio.NewReader(conn)
	_, body, err := myRead(r, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	g, err := myParseGreeting(body)
	if err != nil {
		t.Fatal(err)
	}
	if g.plugin != myNativePlugin || len(g.scramble) != 20 || g.caps&myLocalFiles != 0 {
		t.Fatalf("greeting %+v", g)
	}
	caps := g.caps & (myProtocol41 | mySecureConnection | myPluginAuth | myLongPassword | myTransactions | myDeprecateEOF | myMultiResults)
	b := binary.LittleEndian.AppendUint32(nil, caps)
	b = binary.LittleEndian.AppendUint32(b, 1<<24)
	b = append(b, 45)
	b = append(b, make([]byte, 23)...)
	b = append(b, "whoever\x00"...)
	b = append(b, 0) // no auth data
	b = append(b, myNativePlugin+"\x00"...)
	_ = myWrite(conn, 1, b)
	return conn, r, caps
}
