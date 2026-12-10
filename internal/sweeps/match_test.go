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

func TestMatcher_NestedValuesStayLinear(t *testing.T) {
	// "a", "aa", ..., a^1500: every position ends 1500 matches, and
	// copied output lists would hold ~1.1M entries.
	var vals []string
	for i := 1; i <= 1500; i++ {
		vals = append(vals, strings.Repeat("a", i))
	}
	done := make(chan int)
	go func() {
		m := newMatcher(vals)
		n := 0
		m.find(strings.Repeat("a", 2<<20), func(string, int) { n++ })
		done <- n
	}()
	select {
	case n := <-done:
		if n != 1500 {
			t.Fatalf("hits = %d, want 1500", n)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("nested values are not linear")
	}
}

func TestLineCounter_OutOfOrderOffsetsStayFast(t *testing.T) {
	text := strings.Repeat("0123456789\n", 400000) // 4.4 MB
	lc := newLineCounter(text)
	done := make(chan bool)
	go func() {
		ok := true
		for i := 0; i < 20000; i++ {
			off := len(text) - 1 - (i*997)%len(text)
			got := lc.at(off)
			if i < 5 && got != strings.Count(text[:off], "\n") {
				ok = false
			}
		}
		done <- ok
	}()
	select {
	case ok := <-done:
		if !ok {
			t.Fatal("wrong line count")
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("out-of-order offsets rescan the text")
	}
}

func TestMatcher_RemoveIsConstantTime(t *testing.T) {
	var vals []string
	for i := 0; i < 60000; i++ {
		vals = append(vals, "value-"+itoa(i)+"-x")
	}
	m := newMatcher(vals)
	start := time.Now()
	for _, v := range vals {
		m.remove(v)
	}
	if el := time.Since(start); el > 500*time.Millisecond {
		t.Fatalf("removing %d values took %s", len(vals), el)
	}
	if !m.empty() {
		t.Fatal("matcher not empty after removing every value")
	}
}
