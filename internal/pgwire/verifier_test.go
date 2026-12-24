package pgwire

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"testing"
)

// По проверочной строке сервер узнаёт пароль: разговор SCRAM из RFC 7677
// (pencil), сервер в нём знает только её.
func TestVerifier(t *testing.T) {
	salt, _ := base64.StdEncoding.DecodeString("W22ZaJ0SNY7soEsUEjb6gQ==")
	v, err := verifier("pencil", salt, 4096)
	if err != nil {
		t.Fatal(err)
	}
	rest, ok := strings.CutPrefix(v, "SCRAM-SHA-256$4096:W22ZaJ0SNY7soEsUEjb6gQ==$")
	stored64, server64, ok2 := strings.Cut(rest, ":")
	if !ok || !ok2 {
		t.Fatalf("the verifier %q", v)
	}
	stored, _ := base64.StdEncoding.DecodeString(stored64)
	server, _ := base64.StdEncoding.DecodeString(server64)

	c, _ := newScram("pencil", []byte("rOprNGfwEbeRWgbNEkqO"))
	c.user = "user"
	c.first()
	final, err := c.final([]byte("r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096"))
	if err != nil {
		t.Fatal(err)
	}
	_, p, _ := strings.Cut(string(final), ",p=")
	proof, _ := base64.StdEncoding.DecodeString(p)
	key := mac(stored, c.authMessage)
	for i := range key {
		key[i] ^= proof[i]
	}
	if got := sha256.Sum256(key); !hmac.Equal(got[:], stored) {
		t.Error("the server with this verifier does not take the right password")
	}
	if err := c.verify([]byte("v=" + base64.StdEncoding.EncodeToString(mac(server, c.authMessage)))); err != nil {
		t.Error(err)
	}
}

func TestVerifierIsNotThePassword(t *testing.T) {
	a, err := Verifier("s3cret-Password")
	b, err2 := Verifier("s3cret-Password")
	if err != nil || err2 != nil || a == b || strings.Contains(a, "s3cret") {
		t.Errorf("%q %q %v %v", a, b, err, err2)
	}
	for _, bad := range []string{"", "with space", "пароль", "tab\tin"} {
		if v, err := Verifier(bad); err == nil {
			t.Errorf("%q gives %q", bad, v)
		}
	}
}
