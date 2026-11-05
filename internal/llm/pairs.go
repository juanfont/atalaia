package llm

import (
	"math"
	"regexp"
	"strings"

	"github.com/juanfont/atalaia/internal/detector"
)

// accessKeyIDKeys name the public half of an access-key pair: the
// account identifier S3, MinIO and AWS clients send alongside the
// secret. Keys are normalized by normKey.
var accessKeyIDKeys = map[string]bool{
	"accesskey": true, "accesskeyid": true, "awsaccesskeyid": true,
	"s3accesskey": true, "s3accesskeyid": true, "minioaccesskey": true,
	"rootuser": true, "miniorootuser": true,
}

// secretHalfKeys name the secret half of the same pairs.
var secretHalfKeys = map[string]bool{
	"secretkey": true, "secretaccesskey": true, "awssecretaccesskey": true,
	"s3secretkey": true, "s3secretaccesskey": true, "miniosecretkey": true,
	"rootpassword": true, "miniorootpassword": true,
}

// accessKeyIDReason is the fixed verdict reason for a paired access key.
const accessKeyIDReason = "access key ID paired with a secret key: an account identifier, not the secret"

// pairWindow is how many lines either side of the access key a secret
// sibling may sit. Pairs are written next to each other in practice.
const pairWindow = 4

// vendorKeyIDRE matches AWS-format access key IDs. Those have their own
// detector rules and teams expect a leaked one reported, so the pairing
// rule leaves them to adjudication. It targets free-form identifiers
// such as root-user or svc-backup.
var vendorKeyIDRE = regexp.MustCompile(`^(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA|AIPA)[A-Z0-9]{16}$`)

// keyValueRE reads "key: value", "KEY=value" and "- key: value" lines,
// optionally quoted keys and an export prefix.
var keyValueRE = regexp.MustCompile(`^\s*(?:-\s+)?(?:export\s+)?["']?([A-Za-z0-9_.\-]+)["']?\s*[:=]\s*(.*?)\s*$`)

func normKey(k string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(k) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// lineKey returns the normalized key and its value on a key/value line.
func lineKey(line string) (key, val string, ok bool) {
	m := keyValueRE.FindStringSubmatch(line)
	if m == nil {
		return "", "", false
	}
	val = m[2]
	if i := strings.Index(val, " #"); i >= 0 {
		val = strings.TrimSpace(val[:i])
	}
	return normKey(m[1]), normalizeCandidate(val), true
}

// pairedAccessKeyID reports whether match is the access-key-ID half of
// an access/secret key pair: the value of an access-key-ID key on its
// line, with a secret-key sibling within pairWindow lines of it in the
// same file. That value is an account identifier, the S3 counterpart
// of a username; the secret is its sibling. Without a sibling the rule
// does not apply, because some services (Azure storage, for one) call
// the secret itself an access key.
func pairedAccessKeyID(idx fileIndex, file string, line int, match string) bool {
	fl, ok := idx[file]
	if !ok {
		return false
	}
	key, val, ok := lineKey(fl.text[line])
	if !ok || !accessKeyIDKeys[key] || val != match || vendorKeyIDRE.MatchString(val) || !identifierShaped(val) {
		return false
	}
	for n := line - pairWindow; n <= line+pairWindow; n++ {
		if n == line {
			continue
		}
		if k, _, ok := lineKey(fl.text[n]); ok && secretHalfKeys[k] {
			return true
		}
	}
	return false
}

// identifierRE is the charset of an account name: letters, digits and
// the separators people put in service account names.
var identifierRE = regexp.MustCompile(`^[A-Za-z0-9._@-]{1,64}$`)

// maxIdentifierEntropy caps the Shannon entropy per character of an
// identifier. A backstop only: short strings cannot carry much entropy,
// so shape decides first.
const maxIdentifierEntropy = 4.0

// identifierShaped reports whether v looks like a chosen name, not a
// generated key: it carries a separator (root-user, svc_backup) or is
// all lowercase (miniouser). Generated keys are upper or mixed case
// without separators (MinIO issues random ones) and stay with the
// model even when paired.
func identifierShaped(v string) bool {
	if !identifierRE.MatchString(v) || shannonEntropy(v) > maxIdentifierEntropy {
		return false
	}
	return strings.ContainsAny(v, "._@-") || v == strings.ToLower(v)
}

func shannonEntropy(s string) float64 {
	if s == "" {
		return 0
	}
	counts := map[rune]int{}
	n := 0
	for _, r := range s {
		counts[r]++
		n++
	}
	h := 0.0
	for _, c := range counts {
		p := float64(c) / float64(n)
		h -= p * math.Log2(p)
	}
	return h
}

// onlyGenericRules reports whether every detection came from a generic
// assignment rule. A vendor-specific rule matched a recognizable token
// format, so a key name cannot overrule it.
func onlyGenericRules(ds []detector.Detection) bool {
	for _, d := range ds {
		if !strings.Contains(strings.ToLower(d.Rule), "generic") {
			return false
		}
	}
	return true
}

// jdkTruststoreDefaultReason is the fixed verdict reason for changeit
// on a JDK truststore line.
const jdkTruststoreDefaultReason = "JDK default truststore password, public"

// jdkTruststoreDefault reports whether match is changeit, the password
// the JDK ships its cacerts truststore with, on a line that refers to a
// truststore. The truststore holds public CA certificates, so its
// public default leaks nothing. Elsewhere changeit may guard a keystore
// with a private key, which is weak configuration worth reporting, so
// the model judges it.
func jdkTruststoreDefault(idx fileIndex, file string, line int, match string) bool {
	if match != "changeit" {
		return false
	}
	fl, ok := idx[file]
	if !ok {
		return false
	}
	text := strings.ToLower(fl.text[line])
	return strings.Contains(text, "cacerts") || strings.Contains(text, "truststore") || strings.Contains(text, "trust-store")
}
