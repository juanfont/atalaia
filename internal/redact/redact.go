// Package redact masks credential bodies for use in API responses and
// non-audit logs. Raw matches must never enter either; only Preview()
// output is safe to surface outside the audit-log opt-in path.
package redact

import (
	"net/url"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/juanfont/atalaia/internal/fingerprint"
)

const mask = "****"

// Preview returns a redacted view of a match. URL credentials with a
// userinfo block are reshaped to "scheme://****:****@host/path", with
// every query value masked too. A URL without userinfo keeps only
// "scheme://host/****", the host through the generic length rule, when
// it has a path, query or fragment. A URL whose host has a colon but no
// all-digit port takes the generic preview whole. Everything
// else, a bare scheme://host included, keeps a head and tail that shrink
// with the value's length, down to nothing.
func Preview(match string) string {
	if match == "" {
		return ""
	}
	// A quoted or padded connection string is still one: parse it bare.
	bare := fingerprint.Normalise(match)
	if r := previewURL(bare); r != "" {
		return r
	}
	if parts := mysqlDSN.FindStringSubmatch(bare); parts != nil {
		return mask + ":" + mask + "@" + parts[3]
	}
	return previewGeneric(match)
}

func previewURL(match string) string {
	u, err := url.Parse(match)
	if err != nil || u.Scheme == "" || u.Host == "" || !plainPort(u.Host) {
		return ""
	}
	if u.User == nil {
		// SAS URLs and webhooks carry the secret in the path, the query
		// or the fragment, and an id beside it: keep only scheme and host.
		// With none of them the host itself may be the credential:
		// leave it to the generic preview.
		if (u.Path == "" || u.Path == "/") && u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" {
			return ""
		}
		// The host may be a token too, as in https://tok:1234/rest@host,
		// meant as userinfo but parsed as host and port.
		return u.Scheme + "://" + previewGeneric(u.Host) + "/" + mask
	}
	// Build the redacted form manually: net/url percent-encodes the
	// mask characters when round-tripped through Userinfo.
	tail := u.Host
	if u.Path != "" {
		tail += u.Path
	}
	if u.RawQuery != "" {
		tail += "?" + maskQuery(u.RawQuery)
	}
	return u.Scheme + "://" + mask + ":" + mask + "@" + tail
}

// plainPort reports whether a URL host is a name with, at most, an
// all-digit port. Anything else after a colon parsed oddly, and the
// whole value takes the generic preview instead.
func plainPort(host string) bool {
	rest := host
	if strings.HasPrefix(rest, "[") {
		end := strings.IndexByte(rest, ']')
		if end < 0 {
			return false
		}
		rest = rest[end+1:]
	}
	i := strings.IndexByte(rest, ':')
	if i < 0 {
		return true
	}
	port := rest[i+1:]
	if port == "" {
		return false
	}
	for _, c := range port {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// maskQuery keeps each parameter's name and masks its value, since SAS
// tokens and webhook secrets live there. A parameter without "=" is
// masked whole: it may be the secret itself.
func maskQuery(raw string) string {
	params := strings.Split(raw, "&")
	for i, p := range params {
		if name, _, ok := strings.Cut(p, "="); ok {
			params[i] = name + "=" + mask
		} else if p != "" {
			params[i] = mask
		}
	}
	return strings.Join(params, "&")
}

// Scrub masks the complete match and credential components of known connection
// strings, query values included, read from the match as is and without its
// surrounding quotes or whitespace. A model may quote just a URL password in its reason even when its
// candidate is the whole URL. Both encoded source spelling and decoded userinfo
// are scrubbed. This does not change grounding or permit decoded candidates.
func Scrub(text, secret string) string {
	if secret == "" {
		return text
	}
	text = strings.ReplaceAll(text, secret, replacement(secret))
	// A model may quote the bare value of a quoted or padded match.
	if bare := fingerprint.Normalise(secret); bare != "" && bare != secret {
		text = strings.ReplaceAll(text, bare, replacement(bare))
	}
	parts := append(credentialParts(secret), credentialParts(fingerprint.Normalise(secret))...)
	sort.Slice(parts, func(i, j int) bool { return len(parts[i]) > len(parts[j]) })
	for _, part := range parts {
		switch {
		case part == "":
		case utf8.RuneCountInString(part) >= minPartRunes:
			text = strings.ReplaceAll(text, part, mask)
		default:
			// A short username or password is real, but replacing it
			// everywhere would also hit pieces of other words.
			text = replaceWholeToken(text, part)
		}
	}
	return text
}

// minPartRunes is the length from which a credential part is masked
// wherever it appears. Shorter query values are parameters (sp=r, sr=b)
// and are not scrubbed; shorter userinfo and DSN parts are masked only
// as whole tokens.
const minPartRunes = 8

// replaceWholeToken masks each occurrence of part bounded by text edges
// or characters that are neither letters nor digits.
func replaceWholeToken(text, part string) string {
	var b strings.Builder
	for {
		i := strings.Index(text, part)
		if i < 0 {
			b.WriteString(text)
			return b.String()
		}
		end := i + len(part)
		before, _ := utf8.DecodeLastRuneInString(text[:i])
		after, _ := utf8.DecodeRuneInString(text[end:])
		if (i == 0 || !isWordRune(before)) && (end == len(text) || !isWordRune(after)) {
			b.WriteString(text[:i])
			b.WriteString(mask)
		} else {
			b.WriteString(text[:end])
		}
		text = text[end:]
	}
}

func isWordRune(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) }

// replacement is what Scrub puts in place of a value: its preview, or
// the mask alone when the value is already in preview form and previews
// to itself, so redaction never silently does nothing.
func replacement(value string) string {
	if p := Preview(value); p != value {
		return p
	}
	return mask
}

// mysqlDSN is the user:password@tcp(...) or user:password@unix(...) form.
// Greedy password matching preserves embedded @ characters.
var mysqlDSN = regexp.MustCompile(`^([^:@/]*):(.*)@((?:tcp|unix)\(.*)$`)

// credentialParts returns every credential component a value holds read
// as a URL and read as a DSN. A value can fit both, so neither reading
// stops the other. Duplicates are dropped.
func credentialParts(secret string) []string {
	var parts []string
	if u, err := url.Parse(secret); err == nil && u.Scheme != "" && u.Host != "" {
		parts = append(parts, queryParts(u.RawQuery)...)
		if u.User != nil {
			password, _ := u.User.Password()
			parts = append(parts, u.User.Username(), password)
			// Userinfo.String() may normalize percent escapes. Extract the
			// original authority too so source spellings are scrubbed exactly.
			_, authority, ok := strings.Cut(secret, "://")
			if ok {
				if end := strings.IndexAny(authority, "/?#"); end >= 0 {
					authority = authority[:end]
				}
				if at := strings.LastIndexByte(authority, '@'); at >= 0 {
					username, rawPassword, _ := strings.Cut(authority[:at], ":")
					parts = append(parts, username, rawPassword)
				}
			}
		}
	}
	if m := mysqlDSN.FindStringSubmatch(secret); m != nil {
		parts = append(parts, m[1:3]...)
	}
	seen := map[string]bool{}
	out := parts[:0]
	for _, p := range parts {
		if p != "" && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

// queryParts returns every query value as written and decoded, and every
// parameter without "=" whole, from minPartRunes long: Preview masks
// them, so a reason quoting one must not show it either. Shorter values
// are parameters such as sp=r, and masking them would rewrite every
// occurrence of the letter across the reason.
func queryParts(raw string) []string {
	var parts []string
	add := func(v string) {
		if utf8.RuneCountInString(v) >= minPartRunes {
			parts = append(parts, v)
		}
	}
	for _, p := range strings.Split(raw, "&") {
		v := p
		if _, value, ok := strings.Cut(p, "="); ok {
			v = value
		}
		add(v)
		if dec, err := url.QueryUnescape(v); err == nil && dec != v {
			add(dec)
		}
	}
	return parts
}

// previewGeneric keeps a head and tail by length in runes: none under
// 16, two of each from 16, four of each from 24. Keeping four at each end
// of a 9-character password showed 8 of its 9 characters.
func previewGeneric(match string) string {
	r := []rune(match)
	keep := 0
	switch n := len(r); {
	case n >= 24:
		keep = 4
	case n >= 16:
		keep = 2
	default:
		return mask
	}
	return string(r[:keep]) + mask + string(r[len(r)-keep:])
}
