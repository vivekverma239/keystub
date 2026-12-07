package dbproxy

import (
	"bufio"
	"bytes"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestParseRedisURL(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want rdTarget
	}{
		{"redis://h", rdTarget{host: "h", port: "6379", tls: tlsDisable}},
		{"redis://:p%40ss@h:6380/2", rdTarget{host: "h", port: "6380", password: "p@ss", db: 2, tls: tlsDisable}},
		{"rediss://default:pw@x.upstash.io:6379", rdTarget{host: "x.upstash.io", port: "6379", user: "default", password: "pw", tls: tlsVerifyFull}},
		{"rediss://u:pw@h/0?ssl_cert_reqs=none", rdTarget{host: "h", port: "6379", user: "u", password: "pw", tls: tlsRequire}},
		{"rediss://h?insecure=true", rdTarget{host: "h", port: "6379", tls: tlsRequire}},
		{"redis://h?db=5", rdTarget{host: "h", port: "6379", db: 5, tls: tlsDisable}},
		{"redis://[::1]:7000", rdTarget{host: "::1", port: "7000", tls: tlsDisable}},
	} {
		got, err := parseRedisURL(tc.in)
		if err != nil || got != tc.want {
			t.Errorf("%s: got %+v, %v", tc.in, got, err)
		}
	}
	for _, bad := range []string{"postgres://h", "redis://:pw@/0", "redis://h/x", "redis://h/-1", "rediss://h?ssl_cert_reqs=bogus"} {
		if _, err := parseRedisURL(bad); err == nil {
			t.Errorf("%q parsed", bad)
		}
	}
}

func TestRedisReplyFrames(t *testing.T) {
	// One reply of each shape, then a push: each frame copies exactly itself.
	frames := []struct {
		raw  string
		push bool
	}{
		{"+OK\r\n", false},
		{"-ERR no\r\n", false},
		{":42\r\n", false},
		{"$5\r\nhello\r\n", false},
		{"$-1\r\n", false},
		{"*2\r\n$1\r\na\r\n*1\r\n:1\r\n", false},
		{"%1\r\n+k\r\n$1\r\nv\r\n", false},
		{"|1\r\n+ttl\r\n:3\r\n$2\r\nhi\r\n", false}, // an attribute, then its value
		{"$?\r\n;2\r\nab\r\n;0\r\n", false},
		{"*?\r\n:1\r\n:2\r\n.\r\n", false},
		{">3\r\n$7\r\nmessage\r\n$1\r\nc\r\n$1\r\nm\r\n", true},
		{"_\r\n", false},
	}
	var all string
	for _, f := range frames {
		all += f.raw
	}
	var out bytes.Buffer
	x := &rdReply{r: bufio.NewReader(strings.NewReader(all)), w: &out}
	for _, f := range frames {
		out.Reset()
		push, err := x.frame(0)
		if err != nil || out.String() != f.raw || push != f.push {
			t.Fatalf("%q: copied %q push=%v err=%v", f.raw, out.String(), push, err)
		}
	}
}

func TestRedisElide(t *testing.T) {
	for in, want := range map[string]string{
		"AUTH secret":                           "AUTH …",
		"auth user secret":                      "auth … …",
		"HELLO 3 AUTH default pw SETNAME app":   "HELLO 3 AUTH … … SETNAME app",
		"MIGRATE h 6379 k 0 5000 AUTH2 u pw":    "MIGRATE h 6379 k 0 5000 AUTH2 … …",
		"ACL SETUSER bob on >pw ~*":             "ACL SETUSER bob on >… ~*",
		"CONFIG SET requirepass pw maxmemory 1": "CONFIG SET requirepass … maxmemory 1",
		"SET a b":                               "SET a b",
	} {
		if got := rdLogText(rdElide(strings.Fields(in)), false); got != want {
			t.Errorf("%s: %s", in, got)
		}
	}
	if rdHelloAuth([]string{"HELLO", "3", "SETNAME", "auth"}) || !rdHelloAuth([]string{"hello", "3", "auth", "u", "p"}) {
		t.Error("HELLO AUTH clause")
	}
	if got := rdLogText([]string{"SET", "a b", ""}, false); got != `SET "a b" ""` {
		t.Errorf("quoting: %s", got)
	}
}

// TestRedisLive needs a real Redis with a password: KEYSTUB_TEST_REDIS is
// its connection string (scripts/dbtest.sh starts one in Docker).
func TestRedisLive(t *testing.T) {
	target := os.Getenv("KEYSTUB_TEST_REDIS")
	if target == "" {
		t.Skip("KEYSTUB_TEST_REDIS isn't set")
	}
	var mu sync.Mutex
	var logged []string
	addr := serveOnce(t, Target{Protocol: Redis, URL: target}, Config{Log: func(s Statement) {
		mu.Lock()
		logged = append(logged, s.Text)
		mu.Unlock()
	}})
	conn, r := rdDial(t, addr)

	// SET and GET, one at a time; a big value streams through.
	big := strings.Repeat("x", 3<<20)
	rdExpect(t, conn, r, rdEncode("SET", "keystub:a", "1"), "+OK")
	rdExpect(t, conn, r, rdEncode("GET", "keystub:a"), "$1", "1")
	rdExpect(t, conn, r, rdEncode("SET", "keystub:big", big), "+OK")
	rdExpect(t, conn, r, rdEncode("STRLEN", "keystub:big"), ":3145728")
	rdExpect(t, conn, r, []byte("PING\r\n"), "+PONG") // inline

	// Pipelined, with an AUTH in the middle: its refusal comes in its place.
	var batch []byte
	batch = append(batch, rdEncode("SET", "keystub:b", "2")...)
	batch = append(batch, rdEncode("AUTH", "default", "guess")...)
	batch = append(batch, rdEncode("GET", "keystub:b")...)
	batch = append(batch, rdEncode("HELLO", "3", "AUTH", "default", "guess")...)
	batch = append(batch, rdEncode("DEL", "keystub:a", "keystub:b", "keystub:big")...)
	if _, err := conn.Write(batch); err != nil {
		t.Fatal(err)
	}
	want := []string{"+OK", "-ERR keystub: AUTH", "$1", "2", "-ERR keystub: HELLO", ":3"}
	for _, w := range want {
		line, err := rdReadLine(r, 1<<10)
		if err != nil || !strings.HasPrefix(string(line), w) {
			t.Fatalf("want %q, got %q %v", w, line, err)
		}
	}
	conn.Close()

	mu.Lock()
	defer mu.Unlock()
	all := strings.Join(logged, "\n")
	if strings.Contains(all, "guess") {
		t.Fatalf("a password was logged:\n%s", all)
	}
	for _, w := range []string{"SET keystub:a 1", "GET keystub:a", "PING", "AUTH … …", "HELLO 3 AUTH … …", "GET keystub:b"} {
		if !strings.Contains(all, w) {
			t.Errorf("log lacks %q:\n%s", w, all)
		}
	}
	for _, l := range logged {
		if len(l) > MaxText {
			t.Errorf("logged %d bytes", len(l))
		}
	}
}

func TestRedisSubscribedAuthCloses(t *testing.T) {
	target := os.Getenv("KEYSTUB_TEST_REDIS")
	if target == "" {
		t.Skip("KEYSTUB_TEST_REDIS isn't set")
	}
	addr := serveOnce(t, Target{Protocol: Redis, URL: target}, Config{})
	conn, r := rdDial(t, addr)
	rdExpect(t, conn, r, rdEncode("SUBSCRIBE", "keystub:ch"), "*3", "$9", "subscribe", "$10", "keystub:ch", ":1")
	_, _ = conn.Write(rdEncode("AUTH", "x"))
	if line, err := rdReadLine(r, 1<<10); err == nil {
		t.Fatalf("got %q, want the connection closed", line)
	}
}

func TestRedisWrongPassword(t *testing.T) {
	target := os.Getenv("KEYSTUB_TEST_REDIS")
	if target == "" {
		t.Skip("KEYSTUB_TEST_REDIS isn't set")
	}
	rt, _ := parseRedisURL(target)
	bad := strings.Replace(target, ":"+rt.password+"@", ":wrong@", 1)
	addr := serveOnce(t, Target{Protocol: Redis, URL: bad}, Config{})
	conn, r := rdDial(t, addr)
	_, _ = conn.Write(rdEncode("PING"))
	line, err := rdReadLine(r, 1<<10)
	if err != nil || !strings.HasPrefix(string(line), "-WRONGPASS") {
		t.Fatalf("got %q %v", line, err)
	}
}

func rdDial(t *testing.T, addr string) (net.Conn, *bufio.Reader) {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	return conn, bufio.NewReader(conn)
}

// rdExpect sends a command and reads the reply's lines.
func rdExpect(t *testing.T, conn net.Conn, r *bufio.Reader, cmd []byte, lines ...string) {
	t.Helper()
	if _, err := conn.Write(cmd); err != nil {
		t.Fatal(err)
	}
	for _, w := range lines {
		line, err := rdReadLine(r, 1<<10)
		if err != nil || string(line) != w {
			t.Fatalf("%q: want %q, got %q %v", cmd[:min(len(cmd), 40)], w, line, err)
		}
	}
}
