package dbproxy

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeServer listens on loopback and runs handle for one connection.
func fakeServer(t *testing.T, handle func(net.Conn)) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
		handle(conn)
	}()
	return l.Addr().String()
}

// serveTracked is serveOnce for one connection, with a channel closed
// when Serve returns.
func serveTracked(t *testing.T, target Target, c Config) (string, chan struct{}) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	done := make(chan struct{})
	go func() {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		_ = Serve(context.Background(), conn, target, c)
		close(done)
	}()
	return l.Addr().String(), done
}

func TestPostgresRefusesClearTextUnverified(t *testing.T) {
	for _, mode := range []string{"disable", "prefer"} {
		t.Run(mode, func(t *testing.T) {
			got := make(chan []byte, 1)
			db := fakeServer(t, func(conn net.Conn) {
				r := bufio.NewReader(conn)
				code, _, err := pgReadStartup(r)
				if code == pgSSLRequest {
					_, _ = conn.Write([]byte{'N'})
					_, _, err = pgReadStartup(r)
				}
				if err != nil {
					return
				}
				_ = pgSend(conn, 'R', []byte{0, 0, 0, 3}) // AuthenticationCleartextPassword
				rest, _ := io.ReadAll(r)
				got <- rest
			})
			addr := serveOnce(t, Target{Protocol: Postgres, URL: "postgres://app:hunter2@" + db + "/main?sslmode=" + mode}, Config{})
			conn, err := net.Dial("tcp", addr)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
			body := binary.BigEndian.AppendUint32(nil, pgProtocol3)
			_, _ = conn.Write(pgFrame(0, append(body, "user\x00x\x00\x00"...)))
			typ, msg, _, err := pgReadMsg(bufio.NewReader(conn), 1<<20)
			if err != nil || typ != 'E' || !strings.Contains(pgErrorText(msg), "sslmode=verify-full") {
				t.Fatalf("got %q %q %v", typ, msg, err)
			}
			if rest := <-got; strings.Contains(string(rest), "hunter2") {
				t.Fatalf("the password was sent: %q", rest)
			}
		})
	}
}

func TestPostgresStartupParams(t *testing.T) {
	got := make(chan [][2]string, 1)
	db := fakeServer(t, func(conn net.Conn) {
		_, body, err := pgReadStartup(bufio.NewReader(conn))
		if err != nil {
			return
		}
		p, _ := pgParams(body)
		got <- p
	})
	addr := serveOnce(t, Target{Protocol: Postgres, URL: "postgres://app:pw@" + db + "?sslmode=disable"}, Config{})
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	body := binary.BigEndian.AppendUint32(nil, pgProtocol3)
	_, _ = conn.Write(pgFrame(0, append(body, "user\x00x\x00database\x00asked\x00_pq_.foo\x00bar\x00application_name\x00t\x00\x00"...)))
	p := <-got
	want := [][2]string{{"user", "app"}, {"database", "asked"}, {"application_name", "t"}}
	if len(p) != len(want) {
		t.Fatalf("params %v", p)
	}
	for i := range want {
		if p[i] != want[i] {
			t.Fatalf("params %v", p)
		}
	}
}

func TestPostgresRefusesOtherProtocol(t *testing.T) {
	addr := serveOnce(t, Target{Protocol: Postgres, URL: "postgres://app:pw@127.0.0.1:1/main"}, Config{})
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	body := binary.BigEndian.AppendUint32(nil, 3<<16|2) // 3.2
	_, _ = conn.Write(pgFrame(0, append(body, "user\x00x\x00\x00"...)))
	typ, msg, _, err := pgReadMsg(bufio.NewReader(conn), 1<<20)
	if err != nil || typ != 'E' || !strings.Contains(pgErrorText(msg), "3.2") {
		t.Fatalf("got %q %q %v", typ, msg, err)
	}
}

// mysqlFullAuthServer is a database that asks for caching_sha2_password
// full authentication, with no TLS. It sends what it got after asking.
func mysqlFullAuthServer(t *testing.T, got chan<- []byte) string {
	return fakeServer(t, func(conn net.Conn) {
		g := myGreeting{version: "8.4.0-fake", connID: 7, charset: 45, caps: myProtocol41 | mySecureConnection | myPluginAuth | myLongPassword | myTransactions}
		if myWrite(conn, 0, myGreetingPacket(g, g.caps)) != nil {
			return
		}
		r := bufio.NewReader(conn)
		seq, _, err := myRead(r, 1<<20)
		if err != nil {
			return
		}
		sw := append([]byte{0xfe}, myCachingPlugin+"\x00"...)
		sw = append(append(sw, strings.Repeat("s", 20)...), 0)
		_ = myWrite(conn, seq+1, sw)
		seq, _, err = myRead(r, 1<<20)
		if err != nil {
			return
		}
		_ = myWrite(conn, seq+1, []byte{1, 4}) // full authentication
		_, body, _ := myRead(r, 1<<20)
		got <- body
	})
}

func TestMySQLRefusesFullAuthUnverified(t *testing.T) {
	got := make(chan []byte, 1)
	db := mysqlFullAuthServer(t, got)
	addr := serveOnce(t, Target{Protocol: MySQL, URL: "mysql://app:hunter2@" + db + "/main"}, Config{})
	conn, r, _ := mysqlHello(t, addr)
	defer conn.Close()
	_, body, err := myRead(r, 1<<20)
	if err != nil || len(body) == 0 || body[0] != 0xff {
		t.Fatalf("got %q %v", body, err)
	}
	for _, w := range []string{"get-server-public-key=true", "allowPublicKeyRetrieval=true", "ssl-mode=VERIFY_IDENTITY"} {
		if !strings.Contains(myErrorText(body), w) {
			t.Errorf("error %q lacks %s", myErrorText(body), w)
		}
	}
	if b := <-got; strings.Contains(string(b), "hunter2") {
		t.Fatalf("the password was sent: %q", b)
	}
}

func TestMySQLFullAuthAsksForKey(t *testing.T) {
	got := make(chan []byte, 1)
	db := mysqlFullAuthServer(t, got)
	addr := serveOnce(t, Target{Protocol: MySQL, URL: "mysql://app:hunter2@" + db + "/main?get-server-public-key=true"}, Config{})
	conn, _, _ := mysqlHello(t, addr)
	defer conn.Close()
	if b := <-got; string(b) != "\x02" {
		t.Fatalf("after full authentication the proxy sent %q, want a request for the key", b)
	}
}

// redisHoldServer is a database that answers nothing until stop, then
// closes.
func redisHoldServer(t *testing.T, stop <-chan struct{}) string {
	return fakeServer(t, func(conn net.Conn) {
		go func() { _, _ = io.Copy(io.Discard, conn) }()
		<-stop
	})
}

// TestRedisRefusalWaitEnds: a refusal waiting behind a blocking command
// (BLPOP k 0) ends when the client goes, or when the database does.
func TestRedisRefusalWaitEnds(t *testing.T) {
	for _, side := range []string{"client", "database"} {
		t.Run(side, func(t *testing.T) {
			stop := make(chan struct{})
			var once sync.Once
			closeDB := func() { once.Do(func() { close(stop) }) }
			t.Cleanup(closeDB)
			db := redisHoldServer(t, stop)
			addr, done := serveTracked(t, Target{Protocol: Redis, URL: "redis://" + db}, Config{})
			conn, _ := rdDial(t, addr)
			_, _ = conn.Write(rdEncode("BLPOP", "k", "0"))
			_, _ = conn.Write(rdEncode("AUTH", "u", "p"))
			time.Sleep(100 * time.Millisecond)
			if side == "client" {
				conn.Close()
			} else {
				closeDB()
			}
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("Serve didn't return")
			}
		})
	}
}

func TestRedisRefusableCommandCaps(t *testing.T) {
	for name, cmd := range map[string][]byte{
		"args":  rdEncode(append([]string{"AUTH"}, strings.Split(strings.Repeat("a,", 64)+"a", ",")...)...),
		"bytes": rdEncode("HELLO", "3", "AUTH", "u", strings.Repeat("p", 70<<10)),
	} {
		t.Run(name, func(t *testing.T) {
			stop := make(chan struct{})
			t.Cleanup(func() { close(stop) })
			db := redisHoldServer(t, stop)
			addr, done := serveTracked(t, Target{Protocol: Redis, URL: "redis://" + db}, Config{})
			conn, r := rdDial(t, addr)
			_, _ = conn.Write(cmd)
			if line, err := rdReadLine(r, 1<<10); err == nil {
				t.Fatalf("got %q, want the connection closed", line)
			}
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("Serve didn't return")
			}
		})
	}
}

func TestRedisQuotedInline(t *testing.T) {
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
	// Pipelined: each refusal in its reply's place.
	_, _ = conn.Write([]byte("PING\r\n\"RESET\"\r\nPING\r\n\"AUTH\" u hunter2\r\nPING\r\n"))
	const refused = "-ERR keystub: quoted inline commands aren't supported; use RESP"
	for _, w := range []string{"+PONG", refused, "+PONG", refused, "+PONG"} {
		line, err := rdReadLine(r, 1<<10)
		if err != nil || string(line) != w {
			t.Fatalf("want %q, got %q %v", w, line, err)
		}
	}
	conn.Close()
	mu.Lock()
	defer mu.Unlock()
	if all := strings.Join(logged, "\n"); strings.Contains(all, "hunter2") {
		t.Fatalf("a password was logged:\n%s", all)
	}
}
