package detector

import "testing"

// Unadded says yes only for a value on a removed or unchanged line inside
// a hunk, and on no added one. Text outside hunks, as a commit message,
// counts for nothing, and neither does a hunk whose counts don't parse.
func TestUnadded(t *testing.T) {
	hunk := "diff --git a/demo/a.env b/demo/a.env\n--- a/demo/a.env\n+++ b/demo/a.env\n@@ -1,3 +1,3 @@\n" +
		" KEP=demo-unchanged-Kp3Hs6\n-OLD=demo-removed-Rt4Vb8\n+NEW=demo-added-Zq7Lw2Xn\n+ALSO=demo-both-Wd5Pn1\n-ALSO=demo-both-Wd5Pn1\n"
	message := "From 0123 Mon Sep 17 00:00:00 2001\nSubject: rotate demo-in-message-Lm4Ty8\n\n    demo-indented-Qa2Zx9\n---\n" + hunk
	unparsed := "diff --git a/demo/b.env b/demo/b.env\n--- a/demo/b.env\n+++ b/demo/b.env\n@@ junk @@\n demo-unparsed-Vb6Nc3\n"
	for value, want := range map[string]bool{
		"demo-unchanged-Kp3Hs6":  true,
		"demo-removed-Rt4Vb8":    true,
		"demo-added-Zq7Lw2Xn":    false,
		"demo-both-Wd5Pn1":       false, // removed and added again: added
		"demo-nowhere-Hq2Ws5":    false,
		"demo-in-message-Lm4Ty8": false,
		"demo-indented-Qa2Zx9":   false,
	} {
		if got := Unadded([]byte(message))(value); got != want {
			t.Errorf("%s: %v, want %v", value, got, want)
		}
	}
	if Unadded([]byte(unparsed))("demo-unparsed-Vb6Nc3") {
		t.Error("a hunk without counts")
	}
}
