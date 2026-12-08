package cli

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"
)

// Databases in init and doctor. A hosted server's catalog has a database
// service per protocol (Postgres, MySQL, MongoDB, Redis): its connection
// string stays in Keystub, and keystub run points the variable at a local
// port that reaches it through the gateway. init knows a database by its
// value's scheme, whatever the variable is called, and tests each one it
// sets up; doctor tests the ones the environment links.

// dbProtocolOf is the database protocol of a connection string, or "".
func dbProtocolOf(v string) string {
	v = strings.TrimSpace(v)
	scheme, _, ok := strings.Cut(v, "://")
	if !ok {
		return ""
	}
	switch strings.ToLower(scheme) {
	case "postgres", "postgresql":
		return "postgres"
	case "mysql", "mariadb":
		return "mysql"
	case "mongodb", "mongodb+srv":
		return "mongodb"
	case "redis", "rediss":
		return "redis"
	}
	return ""
}

// dbVariable is a variable the agent may set a database in: one that names
// a connection, never KEYSTUB_*.
var dbVariable = regexp.MustCompile(`^[A-Z][A-Z0-9_]*_(URL|URI|DSN)$`)

func dbVarOK(name string) bool {
	return dbVariable.MatchString(name) && !strings.HasPrefix(name, "KEYSTUB_")
}

// isLocalDatabaseURL is the agent's own loopback URL (keystub run's), not
// a database to save.
func isLocalDatabaseURL(v string) bool {
	u, err := url.Parse(strings.TrimSpace(v))
	if err != nil {
		return false
	}
	h := u.Hostname()
	return (h == "127.0.0.1" || h == "localhost" || h == "::1") && u.User != nil && u.User.Username() == "keystub"
}

// dbCheck is the server's test of one linked database: whether the
// gateway could sign in, and if not, where it stopped and what to do.
type dbCheck struct {
	Service string `json:"service"`
	Var     string `json:"var,omitempty"`
	OK      bool   `json:"ok"`
	Host    string `json:"host,omitempty"`
	Server  string `json:"server,omitempty"`
	Ms      int64  `json:"ms,omitempty"`
	Stage   string `json:"stage,omitempty"`
	Message string `json:"message,omitempty"`
	Hint    string `json:"hint,omitempty"`
}

// testDatabase asks the server to test a database the environment at path
// links: the gateway signs in to it once, from where every connection to
// it will come.
func (c *ctx) testDatabase(path, service string) dbCheck {
	var out dbCheck
	if err := c.call("POST", path+"/links/"+service+"/test", map[string]any{}, &out); err != nil {
		return dbCheck{Service: service, Stage: "keystub", Message: "couldn't test it: " + err.Error()}
	}
	out.Service = service
	return out
}

// line is a check for a person: "ok (PostgreSQL 17.2, 80 ms)" or what
// failed and the fix.
func (d dbCheck) line() string {
	if d.OK {
		var about []string
		if d.Server != "" {
			about = append(about, d.Server)
		}
		if d.Ms > 0 {
			about = append(about, fmt.Sprintf("%d ms", d.Ms))
		}
		s := "Keystub's gateway signed in"
		if d.Host != "" {
			s += " to " + d.Host
		}
		if len(about) > 0 {
			s += " (" + strings.Join(about, ", ") + ")"
		}
		return s
	}
	s := "Keystub's gateway couldn't sign in"
	if d.Host != "" {
		s += " to " + d.Host
	}
	if d.Message != "" {
		s += ": " + d.Message
	}
	if d.Hint != "" {
		s += ". " + strings.TrimSuffix(d.Hint, ".") + "."
	}
	return s
}

// isDatabaseService says whether id is one of the server's database services.
func isDatabaseService(reads map[string]reader, id string) bool {
	for _, r := range reads {
		if r.database && r.service.ID == id {
			return true
		}
	}
	return false
}

// dbHostUnreachable says whether a connection string's (first) host is one
// the hosted gateway can never reach: this machine, a private network, or
// a Docker Compose service name. Such a database stays in the file.
func dbHostUnreachable(v string) bool {
	_, rest, ok := strings.Cut(strings.TrimSpace(v), "://")
	if !ok {
		return false
	}
	authority := rest
	if i := strings.IndexAny(authority, "/?"); i >= 0 {
		authority = authority[:i]
	}
	if i := strings.LastIndexByte(authority, '@'); i >= 0 {
		authority = authority[i+1:]
	}
	host, _, _ := strings.Cut(authority, ",")
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.ToLower(strings.Trim(host, "[]"))
	if host == "" {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified()
	}
	return host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") ||
		strings.HasSuffix(host, ".internal") || !strings.Contains(host, ".")
}
