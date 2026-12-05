// Package fingerprint derives a keyed, one-way identifier for a secret's
// value, so a client can recognise the same secret in several places
// without ever holding it. The key never leaves the server: without it a
// fingerprint can't be brute-forced from a guessed value.
package fingerprint

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"strings"
)

// Normalise trims whitespace, then strips one matching pair of
// surrounding quotes, so the same value found bare, quoted or followed by
// a newline fingerprints alike. Nothing else is touched.
func Normalise(value string) string {
	value = strings.TrimSpace(value)
	if len(value) >= 2 {
		switch q := value[0]; q {
		case '"', '\'', '`':
			if value[len(value)-1] == q {
				return value[1 : len(value)-1]
			}
		}
	}
	return value
}

// Of returns version + ":" + the unpadded base64url HMAC-SHA256 of the
// normalised value. The version lets a rotated key coexist with old
// fingerprints. It returns "" when key is empty: an unkeyed hash of a
// secret would be guessable, so there is none.
func Of(key []byte, version, value string) string {
	if len(key) == 0 {
		return ""
	}
	m := hmac.New(sha256.New, key)
	m.Write([]byte(Normalise(value)))
	return version + ":" + base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}
