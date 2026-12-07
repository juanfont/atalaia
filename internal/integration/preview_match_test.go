//go:build integration

package integration

import "testing"

const twoFileDiff = `diff --git a/a.env b/a.env
--- a/a.env
+++ b/a.env
@@ -1,1 +1,2 @@
 A=1
+PASS=Tr0ub4dor
diff --git a/b.env b/b.env
--- a/b.env
+++ b/b.env
@@ -1,2 +1,3 @@
 B=1
 C=2
+PASS=Xy9kQ2wz
`

// A bare "****" preview says nothing about the value, so it must not
// match whichever verdict comes first.
func TestFindVerdict_BareMaskMatchesByLocation(t *testing.T) {
	verdicts := []verdict{
		{File: "a.env", Line: 2, MatchPreview: "****", Verdict: "dismissed"},
		{File: "b.env", Line: 3, MatchPreview: "****", Verdict: "confirmed"},
	}
	v, ok := findVerdict(verdicts, []byte(twoFileDiff), "Xy9kQ2wz")
	if !ok || v.File != "b.env" || v.Line != 3 {
		t.Fatalf("got %+v, %v; want the b.env:3 verdict", v, ok)
	}
	if _, ok := findVerdict(verdicts, []byte(twoFileDiff), "NotInTheDiff1"); ok {
		t.Error("a value absent from the diff matched a bare **** preview")
	}
}

func TestFindDiscovery_BareMaskMatchesByLocation(t *testing.T) {
	ds := []discovery{
		{File: "a.env", Line: 2, MatchPreview: "****"},
		{File: "b.env", Line: 3, MatchPreview: "****"},
	}
	d, ok := findDiscovery(ds, []byte(twoFileDiff), discoveryExpectation{Match: "Xy9kQ2wz"})
	if !ok || d.File != "b.env" {
		t.Fatalf("got %+v, %v; want the b.env discovery", d, ok)
	}
}
