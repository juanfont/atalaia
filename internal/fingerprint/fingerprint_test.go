package fingerprint

import (
	"strings"
	"testing"
)

func TestOfIsKeyedAndVersioned(t *testing.T) {
	k := []byte("0123456789abcdef0123456789abcdef")
	a := Of(k, "v1", "AKIAIOSFODNN7EXAMPLE")
	if !strings.HasPrefix(a, "v1:") || strings.Contains(a, "=") {
		t.Fatalf("%q", a)
	}
	if a != Of(k, "v1", `"AKIAIOSFODNN7EXAMPLE"`+"\n") {
		t.Fatal("quotes and whitespace change it")
	}
	if a == Of([]byte("fedcba9876543210fedcba9876543210"), "v1", "AKIAIOSFODNN7EXAMPLE") {
		t.Fatal("key ignored")
	}
	if Of(k, "v2", "AKIAIOSFODNN7EXAMPLE")[:3] != "v2:" {
		t.Fatal("version ignored")
	}
	if Of(nil, "v1", "AKIAIOSFODNN7EXAMPLE") != "" {
		t.Fatal("unkeyed fingerprint")
	}
}

func TestNormalise(t *testing.T) {
	for in, want := range map[string]string{
		"  abc \n":  "abc",
		`"abc"`:     "abc",
		`'abc'`:     "abc",
		"`abc`":     "abc",
		`"abc'`:     `"abc'`,
		`""abc""`:   `"abc"`,
		`"`:         `"`,
		` " abc " `: " abc ",
		"a\"b":      "a\"b",
	} {
		if got := Normalise(in); got != want {
			t.Errorf("Normalise(%q) = %q, want %q", in, got, want)
		}
	}
}
