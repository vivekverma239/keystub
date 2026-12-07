package agent

import (
	"strings"
	"testing"

	"github.com/vivekverma239/keystub/internal/dbproxy"
	"github.com/vivekverma239/keystub/internal/proxy"
)

func TestCleanDatabases(t *testing.T) {
	cat := cleanDatabases(proxy.CatalogResponse{
		Gateway: "https://proxy.keystub.app",
		Databases: []proxy.CatalogDatabase{
			{ID: "main", Name: "Main", Protocol: "postgres", Variable: "DATABASE_URL", Database: "app"},
			{ID: "cache", Name: "Cache", Protocol: "redis", Variable: "REDIS_URL"},
			{ID: "bad id", Name: "Bad", Protocol: "postgres", Variable: "OTHER_URL"},
			{ID: "x", Name: "Unknown", Protocol: "oracle", Variable: "ORACLE_URL"},
			{ID: "y", Name: "Steer", Protocol: "postgres", Variable: "NODE_OPTIONS"},
			{ID: "z", Name: "Ours", Protocol: "postgres", Variable: "KEYSTUB_DB_URL"},
			{ID: "w", Name: "Twice", Protocol: "mysql", Variable: "DATABASE_URL"},
		},
	})
	var got []string
	for _, d := range cat.Databases {
		got = append(got, d.ID)
	}
	if strings.Join(got, ",") != "main,cache" {
		t.Fatalf("kept %v, dropped %v", got, cat.Dropped)
	}
	if len(cat.Dropped) != 5 {
		t.Fatalf("dropped %v", cat.Dropped)
	}
}

func TestCleanDatabasesNeedsAnHTTPSGateway(t *testing.T) {
	for _, gw := range []string{"", "http://proxy.keystub.app", "https://u:p@proxy.keystub.app", "https://proxy.keystub.app/x"} {
		cat := cleanDatabases(proxy.CatalogResponse{Gateway: gw, Databases: []proxy.CatalogDatabase{{ID: "main", Name: "Main", Protocol: "postgres", Variable: "DATABASE_URL"}}})
		if len(cat.Databases) != 0 || cat.Gateway != "" {
			t.Errorf("%q kept", gw)
		}
	}
}

func TestLocalURL(t *testing.T) {
	cases := map[dbproxy.Protocol]string{
		dbproxy.Postgres: "postgres://keystub@127.0.0.1:5000/app?sslmode=disable",
		dbproxy.MySQL:    "mysql://keystub@127.0.0.1:5000/app",
		dbproxy.MongoDB:  "mongodb://127.0.0.1:5000/app?directConnection=true",
		dbproxy.Redis:    "redis://127.0.0.1:5000",
	}
	for p, want := range cases {
		if got := LocalURL(p, "127.0.0.1:5000", "app"); got != want {
			t.Errorf("%s: %q", p, got)
		}
	}
}
