package dbproxy

import (
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"hash"
	"strconv"
	"strings"
)

// scram is the client side of SCRAM (RFC 5802), without channel binding:
// Postgres and MongoDB sign in with it.
type scram struct {
	newHash  func() hash.Hash
	user     string // "" for Postgres, which takes the user from the startup message
	password string
	nonce    string
	bare     string // client-first-message-bare
	salted   []byte
	auth     string // AuthMessage
}

// maxIterations bounds the work a server can ask for.
const maxIterations = 1_000_000

func newSCRAM(sha string, user, password string) *scram {
	h := sha256.New
	if sha == "SHA-1" {
		h = sha1.New
	}
	b := make([]byte, 18)
	_, _ = rand.Read(b)
	return &scram{newHash: h, user: user, password: password, nonce: base64.StdEncoding.EncodeToString(b)}
}

// first is the client-first-message.
func (s *scram) first() []byte {
	s.bare = "n=" + scramName(s.user) + ",r=" + s.nonce
	return []byte("n,," + s.bare)
}

// final reads the server-first-message and returns the client-final-message.
func (s *scram) final(serverFirst []byte) ([]byte, error) {
	attrs := scramAttrs(string(serverFirst))
	nonce, salt64, iter := attrs["r"], attrs["s"], attrs["i"]
	if !strings.HasPrefix(nonce, s.nonce) || len(nonce) == len(s.nonce) {
		return nil, errors.New("dbproxy: the database's SCRAM nonce doesn't extend ours")
	}
	salt, err := base64.StdEncoding.DecodeString(salt64)
	if err != nil || len(salt) == 0 {
		return nil, errors.New("dbproxy: the database's SCRAM salt isn't valid")
	}
	n, err := strconv.Atoi(iter)
	if err != nil || n < 1 || n > maxIterations {
		return nil, errors.New("dbproxy: the database's SCRAM iteration count isn't valid")
	}
	size := s.newHash().Size()
	s.salted, err = pbkdf2.Key(s.newHash, s.password, salt, n, size)
	if err != nil {
		return nil, err
	}
	clientKey := s.mac(s.salted, "Client Key")
	stored := s.newHash()
	stored.Write(clientKey)
	withoutProof := "c=biws,r=" + nonce
	s.auth = s.bare + "," + string(serverFirst) + "," + withoutProof
	sig := s.mac(stored.Sum(nil), s.auth)
	proof := make([]byte, len(clientKey))
	for i := range proof {
		proof[i] = clientKey[i] ^ sig[i]
	}
	return []byte(withoutProof + ",p=" + base64.StdEncoding.EncodeToString(proof)), nil
}

// verify checks the server-final-message's signature.
func (s *scram) verify(serverFinal []byte) error {
	attrs := scramAttrs(string(serverFinal))
	if e, ok := attrs["e"]; ok {
		return errors.New("dbproxy: the database refused the sign-in: " + e)
	}
	got, err := base64.StdEncoding.DecodeString(attrs["v"])
	if err != nil {
		return errors.New("dbproxy: the database's SCRAM signature isn't valid")
	}
	want := s.mac(s.mac(s.salted, "Server Key"), s.auth)
	if subtle.ConstantTimeCompare(got, want) != 1 {
		return errors.New("dbproxy: the database's SCRAM signature doesn't match: not the server we meant to reach")
	}
	return nil
}

func (s *scram) mac(key []byte, msg string) []byte {
	m := hmac.New(s.newHash, key)
	m.Write([]byte(msg))
	return m.Sum(nil)
}

func scramAttrs(msg string) map[string]string {
	out := map[string]string{}
	for _, part := range strings.Split(msg, ",") {
		if len(part) >= 2 && part[1] == '=' {
			out[part[:1]] = part[2:]
		}
	}
	return out
}

// scramName escapes a user name for SCRAM's n= attribute.
func scramName(u string) string {
	return strings.NewReplacer("=", "=3D", ",", "=2C").Replace(u)
}
