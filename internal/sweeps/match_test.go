package sweeps

import (
	"sort"
	"strings"
	"testing"
	"time"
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

func TestMatcher_ShortValuesStayLinear(t *testing.T) {
	vals := []string{"a"}
	for i := 0; i < 2000; i++ {
		vals = append(vals, "aaaaaaaa"+itoa(i))
	}
	m := newMatcher(vals)
	text := strings.Repeat("a", 4<<20)
	done := make(chan struct{})
	go func() {
		m.find(text, func(string, int) {})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("find is not linear in the text")
	}
}
