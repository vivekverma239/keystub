package dbproxy

import "testing"

// RFC 7677's example exchange.
func TestSCRAMSHA256Vector(t *testing.T) {
	s := newSCRAM("SHA-256", "user", "pencil")
	s.nonce = "rOprNGfwEbeRWgbNEkqO"
	if got := string(s.first()); got != "n,,n=user,r=rOprNGfwEbeRWgbNEkqO" {
		t.Fatalf("first = %q", got)
	}
	final, err := s.final([]byte("r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096"))
	if err != nil {
		t.Fatal(err)
	}
	want := "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ="
	if string(final) != want {
		t.Fatalf("final = %q\nwant    %q", final, want)
	}
	if err := s.verify([]byte("v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=")); err != nil {
		t.Fatal(err)
	}
	if err := s.verify([]byte("v=AAAATRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=")); err == nil {
		t.Fatal("a wrong server signature verified")
	}
}

func TestSCRAMRefusesShortNonce(t *testing.T) {
	s := newSCRAM("SHA-256", "", "x")
	s.first()
	if _, err := s.final([]byte("r=other,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096")); err == nil {
		t.Fatal("a nonce that doesn't extend ours was taken")
	}
	if _, err := s.final([]byte("r=" + s.nonce + "x,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=99999999")); err == nil {
		t.Fatal("an iteration count past the cap was taken")
	}
}

func TestRedact(t *testing.T) {
	cases := map[string]string{
		`ALTER ROLE app WITH LOGIN PASSWORD 'hunter''2'`:             `ALTER ROLE app WITH LOGIN PASSWORD '…'`,
		`create user bob identified by "s3cret"`:                     `create user bob identified by '…'`,
		`CREATE USER x IDENTIFIED WITH caching_sha2_password BY 'p'`: `CREATE USER x IDENTIFIED WITH caching_sha2_password BY '…'`,
		`SET PASSWORD = 'abc'`:                                       `SET PASSWORD = '…'`,
		`createUser admin {"pwd":"top\"secret","roles":[]}`:          `createUser admin {"pwd":'…',"roles":[]}`,
		`select password_hash from users where email = 'a@b.c'`:      `select password_hash from users where email = 'a@b.c'`,
	}
	for in, want := range cases {
		if got := Redact(in); got != want {
			t.Errorf("Redact(%q) = %q, want %q", in, got, want)
		}
	}
}
