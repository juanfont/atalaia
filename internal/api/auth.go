package api

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"net/http"
	"strings"

	"github.com/juanfont/atalaia/internal/types"
)

// client is the caller a request authenticated as. An empty name means
// no token is configured at all, the open dev posture.
type client struct {
	name         string
	fingerprints bool
	sweeps       bool
}

// openClient is every caller when no token is configured. It gets no
// fingerprints: an unauthenticated caller could submit guessed values
// and compare their fingerprints with stored ones.
var openClient = client{}

type clientKey struct{}

// clientFrom returns the caller stored by bearerAuth, or openClient
// when the handler runs without it.
func clientFrom(ctx context.Context) client {
	if c, ok := ctx.Value(clientKey{}).(client); ok {
		return c
	}
	return openClient
}

type credential struct {
	client
	digest [sha256.Size]byte
}

// credentials lists every accepted token: the declared clients, and
// server.auth_token as the legacy client without fingerprints. Empty
// tokens are skipped: config validation refuses them, and one must
// never match an empty bearer.
func credentials(s types.ServerConfig) []credential {
	var out []credential
	if s.AuthToken != "" {
		out = append(out, credential{client{name: types.LegacyClientName}, sha256.Sum256([]byte(s.AuthToken))})
	}
	for _, c := range s.Clients {
		if c.Token == "" {
			continue
		}
		out = append(out, credential{client{name: c.Name, fingerprints: c.Fingerprints, sweeps: c.Sweeps}, sha256.Sum256([]byte(c.Token))})
	}
	return out
}

// anyFingerprints reports whether any authenticated client may receive
// fingerprints.
func anyFingerprints(creds []credential) bool {
	for _, c := range creds {
		if c.fingerprints {
			return true
		}
	}
	return false
}

// bearerAuth wraps a handler, requiring `Authorization: Bearer <token>`
// matching one of creds, and stores the matched client in the request
// context. No credentials short-circuits to "no auth required": the
// explicit opt-in pattern keeps zero-config dev deployments running
// without secrets.
//
// Comparing SHA-256 digests keeps each compare constant-time over a
// fixed length, so neither a token's content nor its length leaks.
// Every credential is compared, matched or not.
func bearerAuth(creds []credential, next http.HandlerFunc) http.HandlerFunc {
	if len(creds) == 0 {
		return next
	}
	return func(w http.ResponseWriter, r *http.Request) {
		got, ok := extractBearer(r.Header.Get("Authorization"))
		digest := sha256.Sum256([]byte(got))
		var (
			matched client
			found   bool
		)
		for _, c := range creds {
			if subtle.ConstantTimeCompare(digest[:], c.digest[:]) == 1 {
				matched, found = c.client, true
			}
		}
		if !ok || got == "" || !found {
			w.Header().Set("WWW-Authenticate", `Bearer realm="atalaia"`)
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), clientKey{}, matched)))
	}
}

func extractBearer(header string) (string, bool) {
	const prefix = "Bearer "
	if !strings.HasPrefix(header, prefix) {
		return "", false
	}
	return strings.TrimSpace(header[len(prefix):]), true
}
