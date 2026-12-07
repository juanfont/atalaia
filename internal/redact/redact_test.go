package redact

import (
	"strings"
	"testing"
)

func TestPreview_URL(t *testing.T) {
	in := "postgresql://admin:s3cret@db.example.com:5432/prod"
	got := Preview(in)
	if strings.Contains(got, "admin") || strings.Contains(got, "s3cret") {
		t.Errorf("Preview leaked credentials: %q", got)
	}
	if !strings.Contains(got, "db.example.com") {
		t.Errorf("Preview should keep host visible: %q", got)
	}
	if !strings.Contains(got, "****") {
		t.Errorf("Preview missing mask: %q", got)
	}
}

func TestPreview_GenericByLength(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"abc", "****"},
		{"Tr0ub4dor", "****"},                        // 9: a password shows nothing
		{"0123456789abcde", "****"},                  // 15
		{"0123456789abcdef", "01****ef"},             // 16
		{"AKIAIOSFODNN7EXAMPLE", "AK****LE"},         // 20
		{"0123456789abcdefghijklm", "01****lm"},      // 23
		{"0123456789abcdefghijklmn", "0123****klmn"}, // 24
		{"ghp_abcdefghijklmnopqrstuvwxyz0123456789", "ghp_****6789"},
		// Runes, not bytes: 15 two-byte runes are still under 16.
		{strings.Repeat("ñ", 15), "****"},
		{"ñññ" + strings.Repeat("a", 14) + "ééé", "ññ****éé"}, // 20 runes, 26 bytes
	} {
		if got := Preview(tc.in); got != tc.want {
			t.Errorf("Preview(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestPreview_URLQueryValuesMasked(t *testing.T) {
	in := "https://user:pass@hooks.example.com/in/abc?token=abc123&sig=xyz789&flag"
	want := "https://****:****@hooks.example.com/in/abc?token=****&sig=****&****"
	if got := Preview(in); got != want {
		t.Errorf("Preview = %q, want %q", got, want)
	}
}

func TestPreview_Empty(t *testing.T) {
	if got := Preview(""); got != "" {
		t.Errorf("Preview(\"\") = %q, want \"\"", got)
	}
}

func TestScrub(t *testing.T) {
	secret := "sOqYBsNTwA79IjosZx9y"
	in := "The matched value '" + secret + "' appears to be a literal API key."
	out := Scrub(in, secret)
	if strings.Contains(out, secret) {
		t.Fatalf("Scrub left the raw secret in: %q", out)
	}
	if !strings.Contains(out, Preview(secret)) {
		t.Errorf("Scrub should leave the redacted preview: %q", out)
	}
	// no occurrence -> unchanged
	if got := Scrub("nothing sensitive here", secret); got != "nothing sensitive here" {
		t.Errorf("Scrub mutated text with no secret: %q", got)
	}
	// blank secret -> unchanged
	if got := Scrub("keep me", ""); got != "keep me" {
		t.Errorf("Scrub mutated text on blank secret: %q", got)
	}
}

func TestScrub_NormalisedValue(t *testing.T) {
	secret := `"Kq7vRt2pLm9xZw4b"`
	in := "The value Kq7vRt2pLm9xZw4b is a literal password, quoted as " + secret
	out := Scrub(in, secret)
	if strings.Contains(out, "Kq7vRt2pLm9xZw4b") {
		t.Fatalf("Scrub left the bare value in: %q", out)
	}
	if !strings.Contains(out, "****") {
		t.Errorf("missing mask: %q", out)
	}
}

func TestScrub_ConnectionStringComponents(t *testing.T) {
	for _, tc := range []struct {
		name, secret, reason string
		private              []string
	}{
		{"password fragment", "postgres://reporter:BirchHarbor62@db.internal/reports", "Literal password BirchHarbor62 in a connection string", []string{"BirchHarbor62"}},
		{"encoded and decoded", "https://reader:Pine%4aHill%3a82@service.internal/", "Password Pine%4aHill%3a82 decodes to PineJHill:82", []string{"Pine%4aHill%3a82", "PineJHill:82"}},
		{"token username", "https://q7Nm9Vx4Kr6Ds2Pa@git.internal/repo", "The token q7Nm9Vx4Kr6Ds2Pa is used as username", []string{"q7Nm9Vx4Kr6Ds2Pa"}},
		{"mysql password", "reader:Forest(27)@tcp(db.internal:3306)/orders", "The password Forest(27) is literal", []string{"Forest(27)"}},
		{"mysql embedded at", "reader:Forest@Hill27@tcp(db.internal:3306)/orders", "Password Forest@Hill27 in DSN", []string{"Forest@Hill27"}},
		{"unix socket", "reader:BirchHarbor62@unix(/tmp/db.sock)/orders", "Password BirchHarbor62 in DSN", []string{"BirchHarbor62"}},
		{"quoted URL", `"https://reader:BirchHarbor62@db.internal/x"`, "Password BirchHarbor62 in a quoted URL", []string{"BirchHarbor62"}},
		{"URL with newline", "https://reader:BirchHarbor62@db.internal/x\n", "Password BirchHarbor62 in a URL", []string{"BirchHarbor62"}},
		{"quoted DSN", `'reader:Forest(27)@tcp(db.internal:3306)/orders'`, "The password Forest(27) is literal", []string{"Forest(27)"}},
		{"query token", "https://reader:pw@hooks.internal/in?token=Zq8Wm3Kp7Rt2Lx9V&sig=Ab%2BcD9eF7gH5", "Token Zq8Wm3Kp7Rt2Lx9V and signature Ab%2BcD9eF7gH5, decoded Ab+cD9eF7gH5", []string{"Zq8Wm3Kp7Rt2Lx9V", "Ab%2BcD9eF7gH5", "Ab+cD9eF7gH5"}},
		{"bare query parameter", "https://reader:pw@hooks.internal/in?Zq8Wm3Kp7Rt2Lx9V", "The query is Zq8Wm3Kp7Rt2Lx9V", []string{"Zq8Wm3Kp7Rt2Lx9V"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := Scrub(tc.reason, tc.secret)
			for _, value := range tc.private {
				if strings.Contains(got, value) {
					t.Fatal("credential component leaked")
				}
			}
			if !strings.Contains(got, "****") {
				t.Fatal("missing redaction mask")
			}
		})
	}
}

// TestScrub_ValueBothURLAndDSN covers a value that parses as a URL with
// no userinfo and also fits the DSN form: the DSN password must still be
// scrubbed from a reason.
func TestScrub_ValueBothURLAndDSN(t *testing.T) {
	for _, secret := range []string{
		"reader://db.internal/BirchHarbor62@tcp(db.internal:3306)/orders",
		`"reader://db.internal/BirchHarbor62@tcp(db.internal:3306)/orders"`,
	} {
		const password = "//db.internal/BirchHarbor62" // the DSN form's password group
		got := Scrub("The DSN password is "+password+" here", secret)
		if strings.Contains(got, "BirchHarbor62") {
			t.Errorf("Scrub(%q) kept the DSN password: %q", secret, got)
		}
	}
}

func TestPreview_QuotedOrPaddedConnectionStrings(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{`"https://reader:BirchHarbor62@db.internal/x"`, "https://****:****@db.internal/x"},
		{"https://reader:BirchHarbor62@db.internal/x\n", "https://****:****@db.internal/x"},
		{`'u:pw@tcp(db.internal:3306)/orders'`, "****:****@tcp(db.internal:3306)/orders"},
	} {
		if got := Preview(tc.in); got != tc.want {
			t.Errorf("Preview(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestPreview_URLWithoutUserinfo(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		// The host takes the generic length rule too: it may be a token.
		{"https://acct.blob.core.windows.net/c/b.txt?sv=2021-08-06&sig=Ab%2BcD9eF7gH5iJ3kL1", "https://acct****.net/****"},
		{"https://discord.com/api/webhooks/1234567890/Zq8Wm3Kp7Rt2Lx9VZq8Wm3Kp7Rt2Lx9V", "https://****/****"},
		{"https://hooks.example.com?token=Zq8Wm3Kp7Rt2Lx9V", "https://ho****om/****"},
		{"https://hooks.example.com/#Zq8Wm3Kp7Rt2Lx9V", "https://ho****om/****"},
		{`"https://discord.com/api/webhooks/1/Zq8Wm3Kp7Rt2Lx9V"`, "https://****/****"},
		// Meant as userinfo, parsed as host and port: the host rule hides it.
		{"https://tok:1234/rest@host", "https://****/****"},
		// A host with a colon but no all-digit port: generic, whole value.
		{"https://host:/x", "****"},
		{"https://user:pw@hooks-host.internal:/x", "http****l:/x"},
		// No path, query or fragment: the host itself may be the
		// credential, so it takes the generic preview.
		{"https://hooks.example.com", "http****.com"},
		{"https://hooks.example.com/", "http****com/"},
		{"redis://k3yInTheHost", "re****st"},
	} {
		if got := Preview(tc.in); got != tc.want {
			t.Errorf("Preview(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// TestPreview_NeverReturnsTheMatch walks every branch of Preview: none
// may hand back a non-empty value unchanged.
func TestPreview_NeverReturnsTheMatch(t *testing.T) {
	for _, x := range []string{
		"a", "abc", "Tr0ub4dor", "0123456789abcdef", "0123456789abcdefghijklmn", strings.Repeat("ñ", 30),
		"https://user:pass@db.internal/x?token=abc",
		"https://user@db.internal",
		"https://acct.blob.core.windows.net/c?sig=abc",
		"https://hooks.example.com",
		"https://hooks.example.com/",
		"https://h",
		"redis://k3yInTheHost",
		"u:pw@tcp(db.internal:3306)/orders",
		`"https://hooks.example.com"`,
		"https://hooks.example.com\n",
		`"u:pw@tcp(db.internal:3306)/orders"`,
	} {
		if got := Preview(x); got == x {
			t.Errorf("Preview(%q) returned the match unchanged", x)
		}
	}
}

func TestScrub_NeverLeavesTheMatch(t *testing.T) {
	// Values already in preview form map to themselves; Scrub must still
	// mask them whole rather than silently do nothing.
	for _, secret := range []string{"****", "https://****:****@db.internal/x"} {
		if Preview(secret) != secret {
			t.Fatalf("%q is not a fixed point of Preview", secret)
		}
		got := Scrub("value: "+secret, secret)
		if got != "value: ****" {
			t.Errorf("Scrub with %q = %q, want the match masked whole", secret, got)
		}
	}
}

func TestPreview_MySQLDSN(t *testing.T) {
	// Generic head/tail masking would reveal the entire two-character password.
	if got := Preview("u:pw@tcp(db.internal:3306)/orders"); got != "****:****@tcp(db.internal:3306)/orders" {
		t.Fatalf("unexpected DSN preview: %s", got)
	}
}

// Short query values are parameters, not secrets: masking them rewrote
// every occurrence across the reason, even inside words.
func TestScrub_ShortQueryValuesLeftAlone(t *testing.T) {
	secret := "https://acct.blob.core.windows.net/c?sp=r&sr=b&sig=Ab%2BcD9eF7gH5iJ3kL1"
	reason := "The reader role holds a SAS signature Ab%2BcD9eF7gH5iJ3kL1 for blob b"
	got := Scrub(reason, secret)
	for _, keep := range []string{"The reader role", "for blob b"} {
		if !strings.Contains(got, keep) {
			t.Errorf("Scrub mangled %q: %q", keep, got)
		}
	}
	if strings.Contains(got, "Ab%2BcD9eF7gH5iJ3kL1") {
		t.Errorf("Scrub kept the long query value: %q", got)
	}
}

// Short userinfo and DSN parts are real credentials, but only whole
// tokens of them are masked, never pieces of other words.
func TestScrub_ShortCredentialPartsAsWholeTokens(t *testing.T) {
	for _, secret := range []string{
		"https://admin:p4ss!@db.internal/x",
		"admin:p4ss!@tcp(db.internal:3306)/orders",
	} {
		reason := "Password p4ss! for admin, unlike the word p4ssword or the administrator"
		got := Scrub(reason, secret)
		if strings.Contains(got, "p4ss!") {
			t.Errorf("%s: short password not masked: %q", secret, got)
		}
		if strings.Contains(got, "for admin,") {
			t.Errorf("%s: short username not masked: %q", secret, got)
		}
		for _, keep := range []string{"p4ssword", "administrator"} {
			if !strings.Contains(got, keep) {
				t.Errorf("%s: Scrub mangled %q: %q", secret, keep, got)
			}
		}
	}
}
