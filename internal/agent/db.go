package agent

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/vivekverma239/keystub/internal/dbproxy"
	"github.com/vivekverma239/keystub/internal/proxy"
)

// DBSuffix ends the CONNECT host of a database tunnel: <id>.db.keystub.
const DBSuffix = ".db.keystub"

// LocalDatabase is a database the agent serves on a loopback port.
type LocalDatabase struct {
	ID, Name, Protocol string
	Variable           string // the variable a command gets
	URL                string // its value: the loopback port, no password
	Addr               string
}

var dbID = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// dbVar is a variable a database may set: one that names a connection
// (FOO_URL, FOO_URI, FOO_DSN), never KEYSTUB_* or one a built-in service
// reads. Its value is always the agent's own loopback URL.
var dbVar = regexp.MustCompile(`^[A-Z][A-Z0-9_]*_(URL|URI|DSN)$`)

// cleanDatabases keeps the databases the agent can serve, and the gateway
// only if it's an https:// URL with a host.
func cleanDatabases(cat proxy.CatalogResponse) proxy.CatalogResponse {
	if len(cat.Databases) == 0 {
		return cat
	}
	gw, err := url.Parse(cat.Gateway)
	if err != nil || gw.Scheme != "https" || gw.Hostname() == "" || gw.User != nil || (gw.Path != "" && gw.Path != "/") {
		for _, d := range cat.Databases {
			cat.Dropped = append(cat.Dropped, printable(d.Name)+" (no gateway to reach it through)")
		}
		cat.Databases, cat.Gateway = nil, ""
		return cat
	}
	var out []proxy.CatalogDatabase
	seen := map[string]bool{}
	for _, d := range cat.Databases {
		d.Name = printable(d.Name)
		up := strings.ToUpper(d.Variable)
		known := false
		for _, p := range dbproxy.Protocols {
			known = known || string(p) == d.Protocol
		}
		switch {
		case !dbID.MatchString(d.ID) || !known:
			cat.Dropped = append(cat.Dropped, d.Name+" (not a database this agent serves)")
		case !dbVar.MatchString(d.Variable) || strings.HasPrefix(up, "KEYSTUB_") || builtInVars[up] || seen[d.Variable]:
			cat.Dropped = append(cat.Dropped, d.Name+": "+printable(d.Variable))
		default:
			seen[d.Variable] = true
			d.Database = printable(d.Database)
			out = append(out, d)
		}
	}
	cat.Databases = out
	return cat
}

// dbServer listens for one database's connections and tunnels each one to
// the gateway.
type dbServer struct {
	l       net.Listener
	gateway string // host:port
	tlsHost string
	id      string
	port    string
	token   func() string
	dial    func(ctx context.Context, network, addr string) (net.Conn, error)
	wg      sync.WaitGroup
}

func startDatabases(cat proxy.CatalogResponse, token func() string) ([]LocalDatabase, []*dbServer, error) {
	if len(cat.Databases) == 0 {
		return nil, nil, nil
	}
	gw, _ := url.Parse(cat.Gateway)
	port := gw.Port()
	if port == "" {
		port = "443"
	}
	var dbs []LocalDatabase
	var servers []*dbServer
	for _, d := range cat.Databases {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			for _, s := range servers {
				s.close()
			}
			return nil, nil, fmt.Errorf("database %s: %w", d.Name, err)
		}
		s := &dbServer{
			l: l, gateway: net.JoinHostPort(gw.Hostname(), port), tlsHost: gw.Hostname(), id: d.ID,
			port: dbproxy.DefaultPort(dbproxy.Protocol(d.Protocol)), token: token,
			dial: (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		}
		servers = append(servers, s)
		go s.serve()
		dbs = append(dbs, LocalDatabase{
			ID: d.ID, Name: d.Name, Protocol: d.Protocol, Variable: d.Variable, Addr: l.Addr().String(),
			URL: LocalURL(dbproxy.Protocol(d.Protocol), l.Addr().String(), d.Database),
		})
	}
	return dbs, servers, nil
}

// LocalURL is the connection string a command gets for a database the
// agent serves at addr: no password (the gateway signs in) and no TLS
// (the tunnel to the gateway is TLS).
func LocalURL(p dbproxy.Protocol, addr, database string) string {
	db := url.PathEscape(database)
	switch p {
	case dbproxy.Postgres:
		return "postgres://keystub@" + addr + "/" + db + "?sslmode=disable"
	case dbproxy.MySQL:
		return "mysql://keystub@" + addr + "/" + db
	case dbproxy.MongoDB:
		return "mongodb://" + addr + "/" + db + "?directConnection=true"
	case dbproxy.Redis:
		return "redis://" + addr
	}
	return ""
}

func (s *dbServer) serve() {
	for {
		c, err := s.l.Accept()
		if err != nil {
			return
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.tunnel(c)
		}()
	}
}

func (s *dbServer) close() {
	s.l.Close()
}

// tunnel opens a CONNECT to the gateway for one client connection and
// passes bytes both ways. A refusal closes the client connection: the
// database client reports a closed connection, and the agent the reason.
func (s *dbServer) tunnel(client net.Conn) {
	defer client.Close()
	up, br, err := s.connect(context.Background())
	if err != nil {
		fmt.Fprintf(os.Stderr, "keystub: database %s: %v\n", s.id, err)
		return
	}
	defer up.Close()
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(up, client); closeWrite(up); done <- struct{}{} }()
	go func() { _, _ = io.Copy(client, br); closeWrite(client); done <- struct{}{} }()
	<-done
	<-done
}

func (s *dbServer) connect(ctx context.Context) (net.Conn, *bufio.Reader, error) {
	raw, err := s.dial(ctx, "tcp", s.gateway)
	if err != nil {
		return nil, nil, fmt.Errorf("can't reach the gateway: %w", err)
	}
	c := tls.Client(raw, &tls.Config{MinVersion: tls.VersionTLS12, ServerName: s.tlsHost, NextProtos: []string{"http/1.1"}})
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	target := s.id + DBSuffix + ":" + s.port
	auth := base64.StdEncoding.EncodeToString([]byte("keystub:" + s.token()))
	req := "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\nProxy-Authorization: Basic " + auth + "\r\n\r\n"
	if _, err := io.WriteString(c, req); err != nil {
		c.Close()
		return nil, nil, fmt.Errorf("can't reach the gateway: %w", err)
	}
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		c.Close()
		return nil, nil, fmt.Errorf("the gateway's answer isn't valid: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		c.Close()
		text := strings.TrimSpace(printable(string(msg)))
		if text == "" {
			text = resp.Status
		}
		return nil, nil, errors.New(text)
	}
	_ = c.SetDeadline(time.Time{})
	return c, br, nil
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
		return
	}
	c.Close()
}
