package dbproxy

import (
	"context"
	"errors"
	"net"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

// wrong returns raw with its password replaced, or its database renamed.
func wrong(t *testing.T, raw, password, database string) string {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if password != "" {
		u.User = url.UserPassword(u.User.Username(), password)
	}
	if database != "" {
		u.Path = "/" + database
	}
	return u.String()
}

func TestCheckLive(t *testing.T) {
	for _, tc := range []struct {
		p      Protocol
		env    string
		server string
		noDB   bool // the protocol doesn't check the database's name at sign-in
	}{
		{Postgres, "KEYSTUB_TEST_POSTGRES", "PostgreSQL ", false},
		{MySQL, "KEYSTUB_TEST_MYSQL", "MySQL ", false},
		{MongoDB, "KEYSTUB_TEST_MONGODB", "MongoDB ", true},
		{Redis, "KEYSTUB_TEST_REDIS", "", true},
	} {
		t.Run(string(tc.p), func(t *testing.T) {
			raw := os.Getenv(tc.env)
			if raw == "" {
				t.Skip(tc.env + " isn't set")
			}
			if tc.p == MySQL && !strings.Contains(raw, "?") {
				// A wrong password on MySQL 8 is a full authentication: over
				// unverified TLS Keystub won't send it (a tls stage), so check
				// without TLS, encrypted to the server's key.
				raw += "?ssl-mode=DISABLED&get-server-public-key=true"
			}
			ctx := context.Background()
			ok := Check(ctx, Target{Protocol: tc.p, URL: raw}, Config{})
			if !ok.OK || !strings.HasPrefix(ok.Server, tc.server) || ok.Host != "127.0.0.1" || ok.Stage != "" {
				t.Fatalf("ok: %+v", ok)
			}
			bad := Check(ctx, Target{Protocol: tc.p, URL: wrong(t, raw, "not-the-password", "")}, Config{})
			if bad.OK || bad.Stage != StageAuth || strings.Contains(bad.Message, "not-the-password") {
				t.Fatalf("wrong password: %+v", bad)
			}
			if !tc.noDB {
				nodb := Check(ctx, Target{Protocol: tc.p, URL: wrong(t, raw, "", "no_such_db")}, Config{})
				if nodb.OK || nodb.Stage != StageDatabase {
					t.Fatalf("no database: %+v", nodb)
				}
			}
		})
	}
}

func TestCheckStages(t *testing.T) {
	ctx := context.Background()
	// Nothing listens: the port of a listener just closed.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	r := Check(ctx, Target{Protocol: Postgres, URL: "postgres://u:secret@" + addr + "/db"}, Config{})
	if r.OK || r.Stage != StageConnect || strings.Contains(r.Message, "secret") {
		t.Fatalf("closed port: %+v", r)
	}

	r = Check(ctx, Target{Protocol: MySQL, URL: "mysql://u:p@no-such-host.invalid:3306/db"}, Config{})
	if r.Stage != StageResolve || r.Host != "no-such-host.invalid" {
		t.Fatalf("no such host: %+v", r)
	}

	private := func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.Join(ErrPrivate)
	}
	r = Check(ctx, Target{Protocol: Redis, URL: "redis://:p@10.0.0.1:6379"}, Config{Dial: private})
	if r.Stage != StagePrivate {
		t.Fatalf("private: %+v", r)
	}

	r = Check(ctx, Target{Protocol: Postgres, URL: "postgres://host/db"}, Config{})
	if r.Stage != StageProtocol || !strings.Contains(r.Message, "no user") {
		t.Fatalf("no user: %+v", r)
	}

	// Something that isn't Postgres: a server that answers the SSL
	// request with garbage.
	l, err = net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
			c.Close()
		}
	}()
	r = Check(ctx, Target{Protocol: Postgres, URL: "postgres://u:p@" + l.Addr().String() + "/db?sslmode=disable"}, Config{})
	if r.OK || r.Stage != StageProtocol {
		t.Fatalf("not postgres: %+v", r)
	}
}

func TestCheckHoldsItsDeadline(t *testing.T) {
	// A server that takes the connection and never answers.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	start := time.Now()
	r := Check(ctx, Target{Protocol: Postgres, URL: "postgres://u:p@" + l.Addr().String() + "/db"}, Config{})
	if took := time.Since(start); took > 4*time.Second || r.OK {
		t.Fatalf("took %v: %+v", took, r)
	}
}

func TestCheckMongoHostsAllRefused(t *testing.T) {
	closed := func() string {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		a := l.Addr().String()
		l.Close()
		return a
	}
	r := Check(context.Background(), Target{Protocol: MongoDB, URL: "mongodb://u:p@" + closed() + "," + closed() + "," + closed() + "/db"}, Config{})
	if r.Stage != StageConnect {
		t.Fatalf("%+v", r)
	}
	if p := dbProtocolForTest("mariadb://u:p@h/db"); p != nil {
		t.Fatal(p)
	}
}

func dbProtocolForTest(raw string) error {
	_, err := parseMySQLURL(raw)
	return err
}

// A TCP proxy in front of a database that's down (Fly's, say) accepts the
// connection and drops it: that's no answer (connect), not a wrong server,
// and the message names no socket addresses.
func TestCheckProxyWithNothingBehind(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			if tc, ok := c.(*net.TCPConn); ok {
				_ = tc.SetLinger(0) // a reset, as Fly's proxy sends
			}
			c.Close()
		}
	}()
	addr := l.Addr().String()
	for name, c := range map[string]struct {
		p   Protocol
		raw string
	}{
		"postgres":        {Postgres, "postgres://u:p@" + addr + "/db?sslmode=disable"},
		"postgres direct": {Postgres, "postgres://u:p@" + addr + "/db?sslmode=require&sslnegotiation=direct"},
		"mysql":           {MySQL, "mysql://u:p@" + addr + "/db"},
		"mongodb":         {MongoDB, "mongodb://u:p@" + addr + "/db"},
		"mongodb tls":     {MongoDB, "mongodb://u:p@" + addr + "/db?tls=true"},
		"redis":           {Redis, "redis://:p@" + addr},
		"rediss":          {Redis, "rediss://:p@" + addr},
	} {
		r := Check(context.Background(), Target{Protocol: c.p, URL: c.raw}, Config{})
		if r.OK || r.Stage != StageConnect || strings.Contains(r.Message, "127.0.0.1") || strings.Contains(r.Message, "tcp") {
			t.Errorf("%s: %+v", name, r)
		}
	}

	// One that accepts and never says anything.
	quiet, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer quiet.Close()
	go func() {
		for {
			c, err := quiet.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	r := Check(ctx, Target{Protocol: MySQL, URL: "mysql://u:p@" + quiet.Addr().String() + "/db"}, Config{})
	if r.Stage != StageConnect {
		t.Fatalf("quiet: %+v", r)
	}
}
