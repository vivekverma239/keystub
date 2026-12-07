package gateway

import (
	"bufio"
	"encoding/binary"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"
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
