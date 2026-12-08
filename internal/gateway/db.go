package gateway

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/vivekverma239/keystub/internal/agent"
	"github.com/vivekverma239/keystub/internal/dbproxy"
	"github.com/vivekverma239/keystub/internal/proxy"
)

// A CONNECT to <id>.db.keystub:<port> is a database tunnel: the gateway
// asks the edge for database <id> of the token's environment (POST
// /gateway/db), signs in to it itself and passes the box's statements on,
// sending each to the edge's log (POST /gateway/db/log). The box never
// gets the database's password.

// dbAnswer is POST /gateway/db: the token's account and the database,
// with its real connection string. Never logged.
type dbAnswer struct {
	AccountID string         `json:"accountId"`
	Database  dbproxy.Target `json:"database"`
}

// dbRefused is the edge turning the database down for this token (not
// linked, a limit reached): the box gets 403 with the message.
type dbRefused struct{ msg string }

func (e *dbRefused) Error() string { return e.msg }

// dbID returns the database ID of a database tunnel's host.
func dbID(host string) (string, bool) {
	id, ok := strings.CutSuffix(strings.ToLower(host), agent.DBSuffix)
	return id, ok && id != "" && !strings.Contains(id, ".")
}

func (g *Gateway) serveDB(w http.ResponseWriter, r *http.Request, s *session, token, id string) {
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	target, err := g.dbTarget(ctx, token, id, s.account)
	cancel()
	var no *refused
	var off *dbRefused
	switch {
	case errors.As(err, &no):
		g.authRequired(w, "keystub: "+no.msg)
		return
	case errors.As(err, &off):
		fail(w, http.StatusForbidden, "keystub: "+off.msg)
		return
	case err != nil:
		g.cfg.ErrorLog.Printf("keystub gateway: %v", err)
		fail(w, http.StatusBadGateway, "keystub: couldn't get the database from the edge; try again")
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		fail(w, http.StatusInternalServerError, "keystub: can't take over the connection")
		return
	}
	g.track(r.Context(), tokenKey(token), token)
	conn, brw, err := hj.Hijack()
	if err != nil {
		return
	}
	// Filed, so the recheck closes it once the database isn't the token's.
	untrack := g.trackDB(tokenKey(token), id, token, conn)
	defer untrack()
	if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		conn.Close()
		return
	}
	logs := g.newDBLog(token, id)
	defer logs.close()
	dial := g.dbDial
	err = dbproxy.Serve(context.Background(), &readConn{Conn: conn, r: brw.Reader}, target, dbproxy.Config{Dial: dial, Log: logs.add})
	if err != nil && !errors.Is(err, io.EOF) {
		// Never the error's text: it can quote the database's answer.
		g.cfg.ErrorLog.Printf("keystub gateway: database %s: connection ended with an error", id)
	}
}

// dbCheckGap is how long after a check ends another for the same token
// waits.
const dbCheckGap = 3 * time.Second

type dbCheckState struct {
	running bool
	at      time.Time // when it started, or when it ended
}

// serveDBCheck is POST /db/check: the onboarding test of a database the
// token's environment links. With Authorization: Bearer <token> and
// {"database": id}, the gateway gets the database from the edge as a
// tunnel would, signs in once and answers dbproxy.CheckResult (200), so a
// person sees whether Keystub can reach it from here, the gateway's own
// addresses, and why not. 401 is a token the edge refuses, 403 a database
// it refuses for the token. Nothing is logged but that a check ran.
func (g *Gateway) serveDBCheck(w http.ResponseWriter, r *http.Request) {
	answer := func(status int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	token = strings.TrimSpace(token)
	if !ok || token == "" {
		answer(http.StatusUnauthorized, map[string]string{"error": "send the environment token as Authorization: Bearer <token>"})
		return
	}
	var in struct {
		Database string `json:"database"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&in); err != nil || in.Database == "" || strings.ContainsAny(in.Database, "./ ") {
		answer(http.StatusBadRequest, map[string]string{"error": `send {"database": "<id>"}`})
		return
	}
	s, err := g.session(r.Context(), token)
	var no *refused
	switch {
	case errors.As(err, &no):
		answer(http.StatusUnauthorized, map[string]string{"error": no.msg})
		return
	case errors.Is(err, errBusy):
		answer(http.StatusServiceUnavailable, map[string]string{"error": "the gateway is busy; try again"})
		return
	case err != nil:
		g.cfg.ErrorLog.Printf("keystub gateway: %v", err)
		answer(http.StatusBadGateway, map[string]string{"error": "couldn't check the token with the edge; try again"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	target, err := g.dbTarget(ctx, token, in.Database, s.account)
	cancel()
	var off *dbRefused
	switch {
	case errors.As(err, &no):
		answer(http.StatusUnauthorized, map[string]string{"error": no.msg})
		return
	case errors.As(err, &off):
		answer(http.StatusForbidden, map[string]string{"error": off.msg})
		return
	case err != nil:
		g.cfg.ErrorLog.Printf("keystub gateway: %v", err)
		answer(http.StatusBadGateway, map[string]string{"error": "couldn't get the database from the edge; try again"})
		return
	}
	// One check per token at a time, and a few seconds apart: each is a
	// real sign-in, and failed ones can lock the database's user out.
	key := tokenKey(token)
	g.mu.Lock()
	if g.dbChecks == nil {
		g.dbChecks = map[string]dbCheckState{}
	}
	if st, ok := g.dbChecks[key]; ok && (st.running || time.Since(st.at) < dbCheckGap) {
		g.mu.Unlock()
		answer(http.StatusTooManyRequests, map[string]string{"error": "a check of this token's database is running or just ran; try again in a few seconds"})
		return
	}
	now := time.Now()
	for k, st := range g.dbChecks {
		if !st.running && now.Sub(st.at) > time.Minute {
			delete(g.dbChecks, k)
		}
	}
	g.dbChecks[key] = dbCheckState{running: true, at: now}
	g.mu.Unlock()
	defer func() {
		g.mu.Lock()
		g.dbChecks[key] = dbCheckState{at: time.Now()}
		g.mu.Unlock()
	}()
	res := dbproxy.Check(r.Context(), target, dbproxy.Config{Dial: g.dbDial})
	g.cfg.ErrorLog.Printf("keystub gateway: database %s: check %s", in.Database, map[bool]string{true: "passed", false: "failed at " + string(res.Stage)}[res.OK])
	answer(http.StatusOK, res)
}

func (g *Gateway) dbDial(ctx context.Context, network, addr string) (net.Conn, error) {
	if g.blockPrivate {
		c, err := proxy.PublicDialer().DialContext(ctx, network, addr)
		if proxy.IsPrivateRefusal(err) {
			return nil, dbproxy.ErrPrivate
		}
		return c, err
	}
	return g.dial(network, addr)
}

func (g *Gateway) dbTarget(ctx context.Context, token, id, account string) (dbproxy.Target, error) {
	var out dbAnswer
	if err := g.callJSON(ctx, "/gateway/db", token, map[string]string{"database": id}, &out); err != nil {
		return dbproxy.Target{}, err
	}
	if out.AccountID != account {
		return dbproxy.Target{}, errors.New("the edge sent a database for another account than the token's")
	}
	return out.Database, nil
}

// dbTunnel is a database of a token, for the recheck.
type dbTunnel struct{ key, id string }

// trackDB files an open database tunnel; the returned func unfiles it.
func (g *Gateway) trackDB(key, id, token string, conn net.Conn) func() {
	k := dbTunnel{key, id}
	g.mu.Lock()
	if g.dbOpen[k] == nil {
		g.dbOpen[k] = map[net.Conn]string{}
	}
	g.dbOpen[k][conn] = token
	g.mu.Unlock()
	return func() {
		g.mu.Lock()
		delete(g.dbOpen[k], conn)
		if len(g.dbOpen[k]) == 0 {
			delete(g.dbOpen, k)
		}
		g.mu.Unlock()
	}
}

// recheckDB asks the edge for the database again, as a new tunnel would,
// and closes the open tunnels to it if the edge now refuses the token or
// the database (unlinked, a limit reached). An edge that can't be reached
// closes nothing, as for tokens.
func (g *Gateway) recheckDB(k dbTunnel, token string) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var out dbAnswer
	err := g.callJSON(ctx, "/gateway/db", token, map[string]string{"database": k.id}, &out)
	var no *refused
	var off *dbRefused
	if !errors.As(err, &no) && !errors.As(err, &off) {
		return
	}
	g.mu.Lock()
	var conns []net.Conn
	for c := range g.dbOpen[k] {
		conns = append(conns, c)
	}
	g.mu.Unlock()
	for _, c := range conns {
		c.Close()
	}
}

// readConn reads first what the HTTP server had buffered.
type readConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *readConn) Read(p []byte) (int, error) { return c.r.Read(p) }

func (c *readConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

// --- the statement log ---

// dbLogBatch is how many statements go to the edge at once at most, and
// dbLogEvery how often a partial batch goes.
const (
	dbLogBatch = 200
	dbLogEvery = 2 * time.Second
	// dbLogMax bounds statements waiting for the edge; past it they are
	// counted, and the count is logged instead.
	dbLogMax = 5000
	// dbLogBytes bounds a batch's encoded statements.
	dbLogBytes = 900 << 10
	// dbLogBudget bounds the text of statements waiting for the edge
	// across all connections; past it they are counted as dropped.
	dbLogBudget = 64 << 20
)

type dbLog struct {
	g       *Gateway
	token   string
	id      string
	mu      sync.Mutex
	pending []dbproxy.Statement
	dropped int
	wake    chan struct{}
	stop    chan struct{}
	done    chan struct{}
}

func (g *Gateway) newDBLog(token, id string) *dbLog {
	l := &dbLog{g: g, token: token, id: id, wake: make(chan struct{}, 1), stop: make(chan struct{}), done: make(chan struct{})}
	go l.run()
	return l
}

// dbSize is what a waiting statement counts against the gateway's budget.
func dbSize(s dbproxy.Statement) int64 { return int64(len(s.Text) + len(s.Kind)) }

func (l *dbLog) add(s dbproxy.Statement) {
	size := dbSize(s)
	l.mu.Lock()
	if len(l.pending) >= dbLogMax {
		l.dropped++
	} else if l.g.dbPending.Add(size) > l.g.dbBudget {
		l.g.dbPending.Add(-size)
		l.dropped++
	} else {
		l.pending = append(l.pending, s)
	}
	full := len(l.pending) >= dbLogBatch
	l.mu.Unlock()
	if full {
		select {
		case l.wake <- struct{}{}:
		default:
		}
	}
}

func (l *dbLog) run() {
	defer close(l.done)
	t := time.NewTicker(dbLogEvery)
	defer t.Stop()
	for {
		select {
		case <-l.stop:
			for l.flush() {
			}
			return
		case <-t.C:
		case <-l.wake:
		}
		for l.flush() {
		}
	}
}

// flush sends one batch, and reports whether more are waiting. A batch the
// edge can't take is dropped (and counted), so a slow edge never holds up
// the database connection.
func (l *dbLog) flush() bool {
	l.mu.Lock()
	// At most dbLogBatch statements and dbLogBytes of JSON: an 8 KB
	// statement full of escaped characters encodes to far more.
	n, size := 0, 0
	for n < min(len(l.pending), dbLogBatch) {
		b, _ := json.Marshal(l.pending[n])
		if n > 0 && size+len(b) > dbLogBytes {
			break
		}
		size += len(b)
		n++
	}
	batch := l.pending[:n:n]
	var taken int64
	for _, s := range batch {
		taken += dbSize(s)
	}
	l.g.dbPending.Add(-taken)
	l.pending = l.pending[n:]
	if len(l.pending) == 0 {
		l.pending = nil
	}
	dropped := l.dropped
	l.dropped = 0
	more := len(l.pending) > 0
	l.mu.Unlock()
	if n == 0 && dropped == 0 {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	body := map[string]any{"database": l.id, "statements": batch}
	if dropped > 0 {
		body["dropped"] = dropped
	}
	if err := l.g.callJSON(ctx, "/gateway/db/log", l.token, body, &struct{}{}); err != nil {
		l.g.cfg.ErrorLog.Printf("keystub gateway: database %s: %d statements not logged: %v", l.id, n, err)
		// Counted, so the next batch that goes through says so.
		l.mu.Lock()
		l.dropped += dropped + n
		l.mu.Unlock()
	}
	return more
}

func (l *dbLog) close() {
	close(l.stop)
	<-l.done
}

// callJSON is call with a JSON body.
func (g *Gateway) callJSON(ctx context.Context, route, token string, in, out any) error {
	b, err := json.Marshal(in)
	if err != nil {
		return err
	}
	return g.callBody(ctx, route, token, bytes.NewReader(b), out)
}
