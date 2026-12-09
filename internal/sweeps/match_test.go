package sweeps

import (
	"sort"
	"strings"
	"testing"
)

func TestMatcher_ShortLongAndOverlapping(t *testing.T) {
	m := newMatcher([]string{"pw1", "password-long-1", "word-long"})
	var got []string
	m.find("x password-long-1 and pw1", func(v string, off int) { got = append(got, v+"@"+itoa(off)) })
	sort.Strings(got)
	want := "password-long-1@2|pw1@22|word-long@6"
	if strings.Join(got, "|") != want {
		t.Fatalf("got %v, want %s", got, want)
	}
	m.remove("pw1")
	got = nil
	m.find("pw1", func(v string, _ int) { got = append(got, v) })
	if len(got) != 0 {
		t.Fatalf("removed value still found: %v", got)
	}
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for ; i > 0; i /= 10 {
		b = append([]byte{byte('0' + i%10)}, b...)
	}
	return string(b)
}
