package dbproxy

import (
	"bufio"
	"context"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestParseMongoURL(t *testing.T) {
	for _, tc := range []struct {
		url        string
		hosts      []string
		user, pass string
		authSource string
		mechanism  string
		tls        tlsMode
		srv        bool
	}{
		{"mongodb://app:s%40cret@db1.example.com:27018,db2.example.com/main?authSource=admin&tls=true&authMechanism=SCRAM-SHA-1",
			[]string{"db1.example.com:27018", "db2.example.com:27017"}, "app", "s@cret", "admin", "SCRAM-SHA-1", tlsVerifyFull, false},
		{"mongodb://u:p@h", []string{"h:27017"}, "u", "p", "admin", "", tlsDisable, false},
		{"mongodb://u:p@h/sales?replicaSet=rs0", []string{"h:27017"}, "u", "p", "sales", "", tlsDisable, false},
		{"mongodb://h/?authsource=x&SSL=true&tlsInsecure=true", []string{"h:27017"}, "", "", "x", "", tlsRequire, false},
		{"mongodb://h/?tls=true&tlsAllowInvalidCertificates=true", []string{"h:27017"}, "", "", "admin", "", tlsRequire, false},
		{"mongodb://h/?tls=true&tlsAllowInvalidHostnames=true", []string{"h:27017"}, "", "", "admin", "", tlsVerifyCA, false},
		{"mongodb://[::1]:27019,[::1]/x", []string{"[::1]:27019", "[::1]:27017"}, "", "", "x", "", tlsDisable, false},
		{"mongodb+srv://u:p%2Fq@cluster0.abc.mongodb.net/main?retryWrites=true", []string{"cluster0.abc.mongodb.net"}, "u", "p/q", "main", "", tlsVerifyFull, true},
		{"mongodb+srv://u:p@cluster0.abc.mongodb.net/?tls=false", []string{"cluster0.abc.mongodb.net"}, "u", "p", "admin", "", tlsDisable, true},
	} {
		mt, err := parseMongoURL(tc.url)
		if err != nil {
			t.Errorf("%s: %v", tc.url, err)
			continue
		}
		if !slices.Equal(mt.hosts, tc.hosts) || mt.user != tc.user || mt.password != tc.pass || mt.authSource != tc.authSource ||
			mt.mechanism != tc.mechanism || mt.tls != tc.tls || mt.srv != tc.srv {
			t.Errorf("%s: parsed %+v", tc.url, mt)
		}
	}
	if mt, _ := parseMongoURL("mongodb://h/?directConnection=true"); !mt.direct {
		t.Error("directConnection not read")
	}
	for _, bad := range []string{
		"postgres://h/d", "mongodb//h", "mongodb://u:p@/x", "mongodb://h:abc/", "mongodb://h,,i/",
		"mongodb+srv://u:p@h1.a.com,h2.a.com/x", "mongodb+srv://u:p@h.a.com:27017/",
		"mongodb://u:p@h/x?authMechanism=MONGODB-X509", "mongodb://h/?authMechanism=SCRAM-SHA-256",
		"mongodb://h/?tls=maybe", "mongodb://a,b/?directConnection=true", "mongodb://u:p%zz@h/",
	} {
		if _, err := parseMongoURL(bad); err == nil {
			t.Errorf("%q parsed", bad)
		}
	}
}

func TestSRVHostOK(t *testing.T) {
	for _, tc := range []struct {
		name, target string
		ok           bool
	}{
		{"cluster0.abc.mongodb.net", "shard-00-00.abc.mongodb.net", true},
		{"cluster0.abc.mongodb.net", "evil.example.com", false},
		{"cluster0.abc.mongodb.net", "xabc.mongodb.net", false},
		{"example.com", "db.example.com", true},
		{"example.com", "example.com", false},
	} {
		if got := srvHostOK(tc.name, tc.target); got != tc.ok {
			t.Errorf("srvHostOK(%q, %q) = %v", tc.name, tc.target, got)
		}
	}
}

func TestBSONRoundTripAndSummary(t *testing.T) {
	inner := bsonDoc{bDoc("age", bsonDoc{bInt32("$gt", 30)}), bStr("name", `a"b`)}
	d := bsonDoc{bStr("find", "users"), bDoc("filter", inner), bInt64("limit", 5), bDouble("f", 1.5),
		bBool("b", true), bNull("n"), bBin("bin", []byte{1, 2}), bArray("arr", bInt32("", 1), bStr("", "x")),
		bStr("$db", "main"), bDoc("lsid", bsonDoc{bInt32("id", 1)})}
	raw := d.encode()
	back, err := bsonDecode(raw)
	if err != nil {
		t.Fatal(err)
	}
	if string(back.encode()) != string(raw) {
		t.Fatal("round trip changed the document")
	}
	got := mongoSummary(opMessage{body: back})
	want := `find users {"filter":{"age":{"$gt":30},"name":"a\"b"},"limit":5,"f":1.5,"b":true,"n":null,"bin":BinData(0,"AQI="),"arr":[1,"x"]}`
	if got != want {
		t.Fatalf("summary\n got %s\nwant %s", got, want)
	}

	// An OP_MSG with a document sequence, as drivers send inserts.
	om := opMessage{body: bsonDoc{bStr("insert", "t"), bStr("$db", "main")},
		seqs: []opMsgSeq{{id: "documents", docs: append(bsonDoc{bInt32("x", 1)}.encode(), bsonDoc{bInt32("x", 2)}.encode()...)}}}
	parsed, err := parseOpMsg(om.encode())
	if err != nil {
		t.Fatal(err)
	}
	if got := mongoSummary(parsed); got != `insert t {"documents":[{"x":1},{"x":2}]}` {
		t.Fatalf("insert summary %s", got)
	}

	for _, tc := range []struct {
		lo, hi uint64
		want   string
	}{
		{15, 0x3040000000000000 - 1<<49, "1.5"}, // 15E-1
		{0, 0x3040000000000000, "0"},
		{12345, 0xB040000000000000, "-12345"},
		{0, 0x7800000000000000, "Infinity"},
	} {
		b := le.AppendUint64(le.AppendUint64(nil, tc.lo), tc.hi)
		if got := decimal128String(b); got != tc.want {
			t.Errorf("decimal128 %x %x = %s, want %s", tc.hi, tc.lo, got, tc.want)
		}
	}
	if _, err := bsonDecode([]byte{6, 0, 0, 0, 0x42, 0}); err == nil {
		t.Error("a bad document decoded")
	}
}

// TestMongoLive needs a real MongoDB: KEYSTUB_TEST_MONGODB is its
// connection string (scripts/dbtest.sh starts one in Docker).
func TestMongoLive(t *testing.T) {
	target := os.Getenv("KEYSTUB_TEST_MONGODB")
	if target == "" {
		t.Skip("KEYSTUB_TEST_MONGODB isn't set")
	}
	var mu sync.Mutex
	var logged []Statement
	addr := serveOnce(t, Target{Protocol: MongoDB, URL: target}, Config{Log: func(s Statement) {
		mu.Lock()
		logged = append(logged, s)
		mu.Unlock()
	}})
	mc := dialMongo(t, addr)

	// A driver's hello: what Keystub must take out is taken out.
	reply, err := mc.command(bsonDoc{bInt32("hello", 1), bStr("$db", "admin"),
		bDoc("client", bsonDoc{bDoc("application", bsonDoc{bStr("name", "keystub-test")}),
			bDoc("driver", bsonDoc{bStr("name", "keystub-test"), bStr("version", "0")}), bDoc("os", bsonDoc{bStr("type", "Darwin")})}),
		bArray("compression", bStr("", "zstd")), bStr("saslSupportedMechs", "admin.app")})
	if err != nil || !reply.get("ok").truthy() {
		t.Fatalf("hello: %v %v", reply, err)
	}
	if !reply.get("isWritablePrimary").truthy() {
		t.Fatalf("hello reply %v", reply)
	}
	for _, k := range []string{"saslSupportedMechs", "speculativeAuthenticate", "compression"} {
		if reply.get(k).typ != 0 {
			t.Errorf("hello reply has %s", k)
		}
	}
	// A second hello, as monitors send: still fine.
	if reply, err := mc.command(bsonDoc{bInt32("isMaster", 1), bStr("$db", "admin")}); err != nil || !reply.get("ok").truthy() {
		t.Fatalf("isMaster: %v %v", reply, err)
	}

	// The driver signing in itself is refused.
	reply, err = mc.command(bsonDoc{bInt32("saslStart", 1), bStr("mechanism", "SCRAM-SHA-256"), bBin("payload", []byte("n,,n=x,r=y")), bStr("$db", "admin")})
	if err != nil || reply.get("ok").truthy() || !strings.Contains(reply.get("errmsg").str(), "sign-in is done by Keystub") {
		t.Fatalf("saslStart answered %v %v", reply, err)
	}

	coll := "keystub_test"
	_, _ = mc.command(bsonDoc{bStr("drop", coll), bStr("$db", "main")})
	reply, err = mc.command(bsonDoc{bStr("insert", coll), bArray("documents", bDoc("", bsonDoc{bInt32("x", 42)})), bStr("$db", "main")})
	if err != nil || !reply.get("ok").truthy() {
		t.Fatalf("insert: %v %v", reply, err)
	}
	if n, _ := reply.get("n").number(); n != 1 {
		t.Fatalf("inserted %v", n)
	}
	reply, err = mc.command(bsonDoc{bStr("find", coll), bDoc("filter", bsonDoc{bInt32("x", 42)}), bStr("$db", "main")})
	if err != nil || !reply.get("ok").truthy() {
		t.Fatalf("find: %v %v", reply, err)
	}
	batch := reply.get("cursor").doc().get("firstBatch").doc()
	if len(batch) != 1 {
		t.Fatalf("found %d documents", len(batch))
	}
	if x, _ := batch[0].doc().get("x").number(); x != 42 {
		t.Fatalf("found %v", batch[0].doc())
	}
	_, _ = mc.command(bsonDoc{bStr("drop", coll), bStr("$db", "main")})
	if _, err := mc.command(bsonDoc{bInt32("ping", 1), bStr("$db", "admin")}); err != nil {
		t.Fatal(err)
	}
	mc.conn.Close()

	mu.Lock()
	defer mu.Unlock()
	var texts []string
	for _, s := range logged {
		if s.Kind != "command" {
			t.Errorf("kind %q", s.Kind)
		}
		texts = append(texts, s.Text)
	}
	want := []string{
		"drop keystub_test",
		`insert keystub_test {"documents":[{"x":42}]}`,
		`find keystub_test {"filter":{"x":42}}`,
		"drop keystub_test",
	}
	if !slices.Equal(texts, want) {
		t.Fatalf("logged %q", texts)
	}
}

func TestMongoWrongPassword(t *testing.T) {
	target := os.Getenv("KEYSTUB_TEST_MONGODB")
	if target == "" {
		t.Skip("KEYSTUB_TEST_MONGODB isn't set")
	}
	mt, _ := parseMongoURL(target)
	bad := strings.Replace(target, ":"+mt.password+"@", ":wrong@", 1)
	client, server := net.Pipe()
	errc := make(chan error, 1)
	go func() { errc <- Serve(context.Background(), server, Target{Protocol: MongoDB, URL: bad}, Config{}) }()
	_ = client.SetDeadline(time.Now().Add(20 * time.Second))
	mc := &mongoConn{conn: client, r: bufio.NewReader(client)}
	reply, err := mc.command(bsonDoc{bInt32("hello", 1), bStr("$db", "admin")})
	if err != nil {
		t.Fatal(err)
	}
	if reply.get("ok").truthy() || !strings.Contains(reply.get("errmsg").str(), "Authentication failed") {
		t.Fatalf("reply %v", reply)
	}
	if code, _ := reply.get("code").number(); code != 18 {
		t.Fatalf("code %v", code)
	}
	if err := <-errc; err == nil || !strings.Contains(err.Error(), "Authentication failed") {
		t.Fatalf("Serve returned %v", err)
	}
}

func dialMongo(t *testing.T, addr string) *mongoConn {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	return &mongoConn{conn: conn, r: bufio.NewReader(conn)}
}
