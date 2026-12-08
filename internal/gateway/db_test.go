package gateway

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/vivekverma239/keystub/internal/dbproxy"
)

func TestDatabaseNotLinkedIsRefused(t *testing.T) {
	e := newFakeEdge(t)
	tok := e.addToken("acct_a")
	_, addr := startGateway(t, e, nil)
	resp, _, _ := connectRaw(t, addr, "main.db.keystub:5432", basic(tok))
	if resp.StatusCode != 403 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	b, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(b), "no database main") {
		t.Fatalf("body %q", b)
	}
}

func TestDatabaseNeedsAToken(t *testing.T) {
	e := newFakeEdge(t)
	_, addr := startGateway(t, e, nil)
	resp, _, _ := connectRaw(t, addr, "main.db.keystub:5432", "")
	if resp.StatusCode != 407 {
		t.Fatalf("status %d", resp.StatusCode)
	}
}

func TestDatabaseAtAPrivateAddressIsRefused(t *testing.T) {
	e := newFakeEdge(t)
	tok := e.addToken("acct_a")
	e.dbs = map[string]string{"main": "postgres://app:secret@127.0.0.1:5432/main"}
	_, addr := startGateway(t, e, nil) // blockPrivate on, as in production
	resp, c, br := connectRaw(t, addr, "main.db.keystub:5432", basic(tok))
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	body := binary.BigEndian.AppendUint32(nil, 196608)
	_, _ = c.Write(frame(append(body, "user\x00x\x00\x00"...)))
	msg, _ := io.ReadAll(br)
	if len(msg) == 0 || msg[0] != 'E' || !strings.Contains(string(msg), "private address") || strings.Contains(string(msg), "secret") {
		t.Fatalf("answer %q", msg)
	}
}

// TestDatabaseEndToEnd needs a real Postgres (KEYSTUB_TEST_POSTGRES; see
// scripts/dbtest.sh).
func TestDatabaseEndToEnd(t *testing.T) {
	target := os.Getenv("KEYSTUB_TEST_POSTGRES")
	if target == "" {
		t.Skip("KEYSTUB_TEST_POSTGRES isn't set")
	}
	e := newFakeEdge(t)
	tok := e.addToken("acct_a")
	e.dbs = map[string]string{"main": target}
	_, addr := startGateway(t, e, func(g *Gateway) {
		g.blockPrivate = false
		g.dial = (&net.Dialer{Timeout: 5 * time.Second}).Dial
	})
	resp, c, br := connectRaw(t, addr, "main.db.keystub:5432", basic(tok))
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))
	body := binary.BigEndian.AppendUint32(nil, 196608)
	_, _ = c.Write(frame(append(body, "user\x00anyone\x00\x00"...)))
	readUntil(t, br, 'Z')
	_, _ = c.Write(append([]byte{'Q'}, frame([]byte("select 'through the gateway'\x00"))...))
	readUntil(t, br, 'Z')
	_, _ = c.Write([]byte{'X', 0, 0, 0, 4})
	c.Close()

	deadline := time.Now().Add(5 * time.Second)
	for {
		e.mu.Lock()
		n := len(e.dbLogs)
		var text string
		if n > 0 {
			sts, _ := e.dbLogs[0]["statements"].([]any)
			if len(sts) > 0 {
				text, _ = sts[0].(map[string]any)["text"].(string)
			}
		}
		e.mu.Unlock()
		if strings.Contains(text, "through the gateway") {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("no statement logged at the edge (%d batches)", n)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func frame(body []byte) []byte {
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(body)+4)), body...)
}

func readUntil(t *testing.T, r *bufio.Reader, want byte) {
	t.Helper()
	for {
		var hdr [5]byte
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			t.Fatal(err)
		}
		n := binary.BigEndian.Uint32(hdr[1:]) - 4
		b := make([]byte, n)
		if _, err := io.ReadFull(r, b); err != nil {
			t.Fatal(err)
		}
		if hdr[0] == 'E' {
			t.Fatalf("error from the database: %q", b)
		}
		if hdr[0] == want {
			return
		}
	}
}

// TestDatabaseUnlinkClosesTunnel: the recheck asks the edge for an open
// tunnel's database again, and closes the tunnel once it's unlinked.
func TestDatabaseUnlinkClosesTunnel(t *testing.T) {
	e := newFakeEdge(t)
	tok := e.addToken("acct_a")
	e.dbs = map[string]string{"main": "postgres://app:secret@127.0.0.1:1/main", "other": "postgres://app:secret@127.0.0.1:1/other"}
	g, addr := startGateway(t, e, func(g *Gateway) { g.blockPrivate = false })
	resp, c, br := connectRaw(t, addr, "main.db.keystub:5432", basic(tok))
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))

	// Still linked: the recheck leaves it open.
	g.recheckOnce()
	g.mu.Lock()
	n := len(g.dbOpen[dbTunnel{tokenKey(tok), "main"}])
	g.mu.Unlock()
	if n != 1 {
		t.Fatalf("%d tunnels filed, want 1", n)
	}

	e.mu.Lock()
	delete(e.dbs, "main")
	e.mu.Unlock()
	g.recheckOnce()
	if _, err := br.ReadByte(); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("the tunnel stayed open: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		g.mu.Lock()
		n := len(g.dbOpen)
		g.mu.Unlock()
		if n == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the closed tunnel is still filed")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestDatabaseLogBudget(t *testing.T) {
	e := newFakeEdge(t)
	tok := e.addToken("acct_a")
	g, _ := startGateway(t, e, func(g *Gateway) { g.dbBudget = 100 })
	l := &dbLog{g: g, token: tok, id: "main", wake: make(chan struct{}, 1)} // not running: nothing is sent
	a := &dbLog{g: g, token: tok, id: "other", wake: make(chan struct{}, 1)}
	st := func(n int) dbproxy.Statement { return dbproxy.Statement{Kind: "query", Text: strings.Repeat("x", n)} }
	l.add(st(60))
	a.add(st(30)) // 95 of 100, across both connections
	a.add(st(10)) // past it
	l.add(st(1))  // 101: past it too
	if len(l.pending) != 1 || len(a.pending) != 1 || a.dropped != 1 || l.dropped != 1 {
		t.Fatalf("pending %d/%d, dropped %d/%d", len(l.pending), len(a.pending), l.dropped, a.dropped)
	}
	l.flush() // takes its statement off the budget
	if got := g.dbPending.Load(); got != 35 {
		t.Fatalf("budget used %d, want 35", got)
	}
	a.add(st(50))
	if len(a.pending) != 2 {
		t.Fatalf("pending %d after room was made", len(a.pending))
	}
}

func postCheck(t *testing.T, addr, token, body string) (int, map[string]any) {
	t.Helper()
	req, _ := http.NewRequest("POST", "http://"+addr+"/db/check", strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func TestDatabaseCheck(t *testing.T) {
	e := newFakeEdge(t)
	tok := e.addToken("acct_a")
	e.dbs = map[string]string{"main": "postgres://app:secret@127.0.0.1:5432/main"}
	_, addr := startGateway(t, e, nil) // private addresses refused, as in production

	if st, _ := postCheck(t, addr, "", `{"database":"main"}`); st != 401 {
		t.Fatalf("no token: %d", st)
	}
	if st, _ := postCheck(t, addr, "sk-stub-"+strings.Repeat("0", 36), `{"database":"main"}`); st != 401 {
		t.Fatalf("unknown token: %d", st)
	}
	if st, _ := postCheck(t, addr, tok, `{}`); st != 400 {
		t.Fatalf("no database: %d", st)
	}
	if st, out := postCheck(t, addr, tok, `{"database":"other"}`); st != 403 || !strings.Contains(out["error"].(string), "no database other") {
		t.Fatalf("not linked: %d %v", st, out)
	}
	st, out := postCheck(t, addr, tok, `{"database":"main"}`)
	if st != 200 || out["ok"] != false || out["stage"] != "private" || out["host"] != "127.0.0.1" {
		t.Fatalf("private: %d %v", st, out)
	}
	if st, _ := postCheck(t, addr, tok, `{"database":"main"}`); st != 429 {
		t.Fatalf("again at once: %d", st)
	}
	if b, _ := json.Marshal(out); strings.Contains(string(b), "secret") {
		t.Fatalf("the password in the answer: %s", b)
	}

	target := os.Getenv("KEYSTUB_TEST_POSTGRES")
	if target == "" {
		return
	}
	e.dbs["main"] = target
	_, addr = startGateway(t, e, func(g *Gateway) { // a new gateway: no recent check

		g.blockPrivate = false
		g.dial = (&net.Dialer{Timeout: 5 * time.Second}).Dial
	})
	st, out = postCheck(t, addr, tok, `{"database":"main"}`)
	if st != 200 || out["ok"] != true || !strings.HasPrefix(out["server"].(string), "PostgreSQL") {
		t.Fatalf("live: %d %v", st, out)
	}
}
