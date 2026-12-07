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

func TestParsePostgresURL(t *testing.T) {
	pt, err := parsePostgresURL("postgresql://app:s%40cret@db.example.com:6543/main?sslmode=verify-full&options=-c%20x%3D1")
	if err != nil {
		t.Fatal(err)
	}
	if pt.host != "db.example.com" || pt.port != "6543" || pt.user != "app" || pt.password != "s@cret" || pt.database != "main" || pt.tls != tlsVerifyFull || pt.options != "-c x=1" {
		t.Fatalf("parsed %+v", pt)
	}
	if pt, _ := parsePostgresURL("postgres://u@h/d"); pt.tls != tlsPrefer || pt.port != "5432" {
		t.Fatalf("defaults: %+v", pt)
	}
	for _, bad := range []string{"mysql://u@h/d", "postgres://u@/d?host=/tmp", "postgres://h/d", "postgres://u@h/d?sslmode=bogus"} {
		if _, err := parsePostgresURL(bad); err == nil {
			t.Errorf("%q parsed", bad)
		}
	}
}

// TestPostgresLive needs a real Postgres: KEYSTUB_TEST_POSTGRES is its
// connection string (scripts/dbtest.sh starts one in Docker).
func TestPostgresLive(t *testing.T) {
	target := os.Getenv("KEYSTUB_TEST_POSTGRES")
	if target == "" {
		t.Skip("KEYSTUB_TEST_POSTGRES isn't set")
	}
	var mu sync.Mutex
	var logged []Statement
	addr := serveOnce(t, Target{Protocol: Postgres, URL: target}, Config{Log: func(s Statement) {
		mu.Lock()
		logged = append(logged, s)
		mu.Unlock()
	}})

	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	r := bufio.NewReader(conn)

	// SSLRequest first, as libpq's sslmode=prefer does: answered no.
	_, _ = conn.Write(binary.BigEndian.AppendUint32([]byte{0, 0, 0, 8}, pgSSLRequest))
	if b, _ := r.ReadByte(); b != 'N' {
		t.Fatalf("SSLRequest answered %q", b)
	}
	body := binary.BigEndian.AppendUint32(nil, pgProtocol3)
	body = append(body, "user\x00whoever\x00database\x00ignored\x00application_name\x00test\x00\x00"...)
	_, _ = conn.Write(pgFrame(0, body))
	typ, msg, _, err := pgReadMsg(r, 1<<20)
	if err != nil || typ != 'R' || binary.BigEndian.Uint32(msg) != 0 {
		t.Fatalf("first answer %q %v %v", typ, msg, err)
	}
	waitReady(t, r)

	_ = pgSend(conn, 'Q', []byte("select 41 + 1 as answer\x00"))
	var row string
	for {
		typ, msg, _, err := pgReadMsg(r, 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		if typ == 'E' {
			t.Fatalf("query failed: %s", pgErrorText(msg))
		}
		if typ == 'D' && len(msg) >= 6 {
			n := binary.BigEndian.Uint32(msg[2:6])
			row = string(msg[6 : 6+n])
		}
		if typ == 'Z' {
			break
		}
	}
	if row != "42" {
		t.Fatalf("row = %q", row)
	}
	_ = pgSend(conn, 'X', nil)
	mu.Lock()
	defer mu.Unlock()
	if len(logged) != 1 || logged[0].Kind != "query" || !strings.Contains(logged[0].Text, "41 + 1") {
		t.Fatalf("logged %+v", logged)
	}
}

func TestPostgresWrongPassword(t *testing.T) {
	target := os.Getenv("KEYSTUB_TEST_POSTGRES")
	if target == "" {
		t.Skip("KEYSTUB_TEST_POSTGRES isn't set")
	}
	pt, _ := parsePostgresURL(target)
	bad := strings.Replace(target, ":"+pt.password+"@", ":wrong@", 1)
	addr := serveOnce(t, Target{Protocol: Postgres, URL: bad}, Config{})
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	body := binary.BigEndian.AppendUint32(nil, pgProtocol3)
	_, _ = conn.Write(pgFrame(0, append(body, "user\x00x\x00\x00"...)))
	typ, msg, _, err := pgReadMsg(bufio.NewReader(conn), 1<<20)
	if err != nil || typ != 'E' {
		t.Fatalf("got %q %v", typ, err)
	}
	if !strings.Contains(pgErrorText(msg), "password") {
		t.Fatalf("error %q", pgErrorText(msg))
	}
}

func waitReady(t *testing.T, r *bufio.Reader) {
	t.Helper()
	for {
		typ, msg, _, err := pgReadMsg(r, 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		if typ == 'E' {
			t.Fatalf("error: %s", pgErrorText(msg))
		}
		if typ == 'Z' {
			return
		}
	}
}

// serveOnce listens on loopback and serves each connection with Serve.
func serveOnce(t *testing.T, target Target, c Config) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() { _ = Serve(context.Background(), conn, target, c) }()
		}
	}()
	return l.Addr().String()
}

var _ = io.EOF
