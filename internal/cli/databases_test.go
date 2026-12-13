package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeDBHosted is a hosted Keystub with the database services, for init
// and doctor: what they call and nothing more.
type fakeDBHosted struct {
	mu     sync.Mutex
	srv    *httptest.Server
	keys   []map[string]any
	links  map[string]string // service -> key id
	tested []string
	result map[string]map[string]any // service -> the test's answer
	env    bool
	// The connect plan's items, and what POST /api/connect was sent.
	planItems []any
	connected []map[string]any
	asked     []string
}

func newFakeDBHosted(t *testing.T) *fakeDBHosted {
	f := &fakeDBHosted{links: map[string]string{}, result: map[string]map[string]any{}}
	mux := http.NewServeMux()
	db := func(id, name, proto, v string) map[string]any {
		return map[string]any{"id": id, "name": name, "kind": "database", "protocol": proto, "variables": []string{v}}
	}
	mux.HandleFunc("GET /api/me", func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, `{"account":{"id":"a"}}`) })
	mux.HandleFunc("GET /api/services", func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, `{"services":[]}`) })
	mux.HandleFunc("GET /api/catalog", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"services": []any{
			map[string]any{"id": "openai", "name": "OpenAI", "envVars": []string{"OPENAI_API_KEY"}, "kind": "stand-in"},
			db("postgres", "Postgres", "postgres", "DATABASE_URL"),
			db("mysql", "MySQL", "mysql", "MYSQL_URL"),
			db("mongodb", "MongoDB", "mongodb", "MONGODB_URI"),
			db("redis", "Redis", "redis", "REDIS_URL"),
		}})
	})
	mux.HandleFunc("GET /api/environments", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.env {
			_, _ = io.WriteString(w, `{"environments":[{"id":"shop/dev"}]}`)
			return
		}
		_, _ = io.WriteString(w, `{"environments":[]}`)
	})
	mux.HandleFunc("GET /api/projects", func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, `{"projects":[]}`) })
	mux.HandleFunc("POST /api/projects", func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, `{"project":{"id":"shop"}}`) })
	mux.HandleFunc("POST /api/environments", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.env = true
		f.mu.Unlock()
		_, _ = io.WriteString(w, `{"environment":{"id":"shop/dev"}}`)
	})
	mux.HandleFunc("GET /api/keys", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": f.keys})
	})
	mux.HandleFunc("POST /api/keys", func(w http.ResponseWriter, r *http.Request) {
		var in map[string]any
		_ = json.NewDecoder(r.Body).Decode(&in)
		f.mu.Lock()
		in["id"] = "key_" + in["service"].(string)
		f.keys = append(f.keys, in)
		f.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"key": map[string]any{"id": in["id"], "service": in["service"], "name": in["name"]}})
	})
	mux.HandleFunc("GET /api/environments/shop/dev/links", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		var ls []map[string]any
		for s, k := range f.links {
			ls = append(ls, map[string]any{"env": "shop/dev", "service": s, "key": map[string]string{"id": k, "name": "shop-dev"}})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"links": ls})
	})
	mux.HandleFunc("PUT /api/environments/shop/dev/links/{svc}", func(w http.ResponseWriter, r *http.Request) {
		var in map[string]any
		_ = json.NewDecoder(r.Body).Decode(&in)
		f.mu.Lock()
		f.links[r.PathValue("svc")] = in["key"].(string)
		f.mu.Unlock()
		_, _ = io.WriteString(w, `{"link":{}}`)
	})
	mux.HandleFunc("POST /api/environments/shop/dev/links/{svc}/test", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		svc := r.PathValue("svc")
		f.tested = append(f.tested, svc)
		if res, ok := f.result[svc]; ok {
			_ = json.NewEncoder(w).Encode(res)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "protocol": svc, "host": "db.example.com", "server": "PostgreSQL 17.2", "ms": 42})
	})
	mux.HandleFunc("POST /api/services", func(w http.ResponseWriter, r *http.Request) {
		var in map[string]any
		_ = json.NewDecoder(r.Body).Decode(&in)
		_ = json.NewEncoder(w).Encode(map[string]any{"service": map[string]any{"id": in["catalog"]}})
	})
	mux.HandleFunc("POST /api/connect/plan", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Variables []string `json:"variables"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		f.mu.Lock()
		defer f.mu.Unlock()
		f.asked = in.Variables
		items := f.planItems
		if items == nil {
			items = []any{}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"env": map[string]any{"id": "shop/dev", "exists": f.env}, "items": items})
	})
	mux.HandleFunc("POST /api/connect", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Items []map[string]any `json:"items"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		f.mu.Lock()
		defer f.mu.Unlock()
		f.connected = append(f.connected, in.Items...)
		var out []any
		for _, it := range in.Items {
			if it["value"] == "bad" {
				out = append(out, map[string]any{"service": it["service"], "result": "error", "error": map[string]any{"status": 400, "message": "that isn't a token"}})
				continue
			}
			out = append(out, map[string]any{"service": it["service"], "result": "saved-and-linked"})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"env": "shop/dev", "created": false, "items": out})
	})
	mux.HandleFunc("GET /api/environments/shop/dev/setup", func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, `{}`) })
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeDBHosted) run(t *testing.T, cmd string, args ...string) result {
	t.Helper()
	var out, errb bytes.Buffer
	home := t.TempDir()
	env := map[string]string{"KEYSTUB_SERVER": f.srv.URL, "KEYSTUB_API_KEY": "skcli_abc", "HOME": home}
	code := Main(Env{
		Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errb,
		Getenv: func(k string) string { return env[k] }, Home: filepath.Join(home, ".keystub"), Hostname: "testbox",
		Sleep: func(time.Duration) {},
	}, cmd, args)
	return result{code, out.String(), errb.String()}
}

func TestInitDatabases(t *testing.T) {
	f := newFakeDBHosted(t)
	f.result["redis"] = map[string]any{"ok": false, "protocol": "redis", "host": "cache.example.com", "stage": "auth", "message": "WRONGPASS invalid username-password pair", "hint": "Check the user and password"}
	path := writeDotenv(t, "shop", strings.Join([]string{
		"DATABASE_URL=mysql://app:dbpass@db.example.com:3306/shop", // MySQL under Postgres's usual name
		"PG_URL=postgres://app:pgpass@pg.example.com/shop",
		"MONGO_URL=mongodb+srv://app:mongopass@cluster0.example.mongodb.net/shop",
		"CACHE=redis://:cachepass@cache.example.com:6379", // no _URL: can't be set by the agent
		"REDIS_URL=redis://:cachepass@cache.example.com:6379",
		"OTHER_PG_URL=postgres://app:x@other.example.com/other", // a second Postgres
		"LOCAL_URL=postgres://keystub@127.0.0.1:5555/shop",      // keystub run's own
		"DEV_URL=postgres://postgres:postgres@localhost/app",    // on this machine
		"COMPOSE_URL=redis://cache:6379",                        // a Compose service
		"",
	}, "\n"))

	res := f.run(t, "init", "--env-file", path, "--dry-run", "--json")
	if res.code != 0 {
		t.Fatalf("dry run: %d %s %s", res.code, res.stdout, res.stderr)
	}
	if strings.Contains(res.stdout, "pass@") {
		t.Fatal("the plan printed a connection string")
	}
	plan := res.json(t)
	got := map[string]string{}
	for _, s := range plan["steps"].([]any) {
		st := s.(map[string]any)
		if st["database"] != true || st["addService"] != false || st["key"] != "shop-dev" {
			t.Errorf("step %v", st)
		}
		got[st["var"].(string)] = st["service"].(string)
	}
	want := map[string]string{"DATABASE_URL": "mysql", "PG_URL": "postgres", "MONGO_URL": "mongodb", "REDIS_URL": "redis"}
	if len(got) != len(want) {
		t.Fatalf("steps %v", got)
	}
	for v, s := range want {
		if got[v] != s {
			t.Errorf("%s: %q, want %q", v, got[v], s)
		}
	}
	skipped := map[string]string{}
	for _, s := range plan["skipped"].([]any) {
		sk := s.(map[string]any)
		skipped[sk["var"].(string)] = sk["reason"].(string)
	}
	if !strings.Contains(skipped["DEV_URL"], "this machine") || !strings.Contains(skipped["COMPOSE_URL"], "this machine") {
		t.Errorf("local databases: %v", skipped)
	}
	if !strings.Contains(skipped["CACHE"], "_URL") || !strings.Contains(skipped["OTHER_PG_URL"], "one database of each kind") || !strings.Contains(skipped["LOCAL_URL"], "local URL") {
		t.Errorf("skipped %v", skipped)
	}

	res = f.run(t, "init", "--env-file", path, "--yes", "--json")
	if res.code != 0 {
		t.Fatalf("init: %d %s %s", res.code, res.stdout, res.stderr)
	}
	if strings.Contains(res.stdout+res.stderr, "pass@") {
		t.Fatal("init printed a connection string")
	}
	saved := map[string]map[string]any{}
	for _, k := range f.keys {
		saved[k["service"].(string)] = k
	}
	if saved["mysql"]["value"] != "mysql://app:dbpass@db.example.com:3306/shop" || saved["mysql"]["variable"] != "DATABASE_URL" {
		t.Errorf("mysql key %v", saved["mysql"])
	}
	if saved["postgres"]["variable"] != "PG_URL" || saved["mongodb"]["variable"] != "MONGO_URL" {
		t.Errorf("variables: %v %v", saved["postgres"], saved["mongodb"])
	}
	if _, has := saved["redis"]["variable"]; has {
		t.Errorf("REDIS_URL is Redis's own variable: %v", saved["redis"])
	}
	if len(f.links) != 4 || len(f.tested) != 4 {
		t.Fatalf("links %v, tested %v", f.links, f.tested)
	}
	out := res.json(t)
	checks := out["checks"].([]any)
	failed := 0
	for _, c := range checks {
		if c.(map[string]any)["ok"] != true {
			failed++
		}
	}
	next := strings.Join(toStrings(out["nextSteps"]), "\n")
	if failed != 1 || !strings.Contains(next, "fix REDIS_URL") || !strings.Contains(next, "WRONGPASS") || !strings.Contains(next, "keystub run") {
		t.Errorf("checks %v\nnext %s", checks, next)
	}

	// Without --json: a line per database.
	f.tested = nil
	doc := f.run(t, "doctor", "shop/dev", "--env-file", path)
	if !strings.Contains(doc.stdout+doc.stderr, "couldn't sign in to cache.example.com") || len(f.tested) != 4 {
		t.Errorf("doctor: %d %s %s (tested %v)", doc.code, doc.stdout, doc.stderr, f.tested)
	}
}

func TestDBProtocolOf(t *testing.T) {
	for v, want := range map[string]string{
		"postgres://a@b/c": "postgres", "postgresql://a@b": "postgres", "mysql://a@b": "mysql", "mariadb://a@b": "mysql",
		"mongodb://a": "mongodb", "mongodb+srv://a": "mongodb", "redis://a": "redis", "rediss://a": "redis",
		"sqlite:///x.db": "", "https://x": "", "": "", "postgres": "",
	} {
		if got := dbProtocolOf(v); got != want {
			t.Errorf("%q: %q", v, got)
		}
	}
}

func TestDBHostUnreachable(t *testing.T) {
	for v, want := range map[string]bool{
		"postgres://u:p@localhost/db": true, "postgres://u:p@127.0.0.1:5432/db": true, "mysql://u:p@10.1.2.3/db": true,
		"redis://cache:6379": true, "mongodb://u:p@[::1]:27017": true, "postgres://u:p@db.internal/x": true,
		"postgres://u:p@db.example.com/db": false, "mongodb+srv://u:p@cluster0.ab.mongodb.net/db": false,
		"mongodb://u:p@a.example.com,b.example.com/db": false, "rediss://default:p@x.upstash.io:6379": false,
	} {
		if got := dbHostUnreachable(v); got != want {
			t.Errorf("%s: %v", v, got)
		}
	}
}
