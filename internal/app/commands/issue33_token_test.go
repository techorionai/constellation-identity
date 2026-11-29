package commands_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/techorionai/constellation-platform-go/auth/jwt"

	adapterjose "github.com/techorionai/constellation-identity/internal/adapters/jose"
	"github.com/techorionai/constellation-identity/internal/app/commands"
	"github.com/techorionai/constellation-identity/internal/domain"
	"github.com/techorionai/constellation-identity/internal/ports/tokensigner"
	"github.com/techorionai/constellation-identity/resources/test/mock"
)

type fixedKey struct{ key tokensigner.Key }

func (f fixedKey) ActiveKey() (tokensigner.Key, error) { return f.key, nil }

// tokenRig has a signing key, a JWKS server, and a verifier of the events
// audience, so that the test checks the token like the events service does.
type tokenRig struct {
	issuer   string
	keys     fixedKey
	verifier *jwt.Verifier
	audit    *mock.Events
	now      time.Time
	ids      int
}

func newTokenRig(t *testing.T) *tokenRig {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwk := domain.PublicJWKOf(&priv.PublicKey)
	jwk.Kid, jwk.Use, jwk.Alg = "k1", "sig", "ES256"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []domain.PublicJWK{jwk}})
	}))
	t.Cleanup(srv.Close)
	v, err := jwt.New(jwt.Config{
		Issuer: srv.URL, Audience: "events", JWKSURL: srv.URL, RefreshInterval: time.Minute,
		MinRefetchInterval: time.Second, Leeway: time.Second, HTTPTimeout: 5 * time.Second, AllowInsecureHTTP: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(v.Close)
	return &tokenRig{
		issuer: srv.URL, keys: fixedKey{tokensigner.Key{KID: "k1", Private: priv}}, verifier: v,
		audit: &mock.Events{}, now: time.Now(),
	}
}

func (r *tokenRig) source(t *testing.T, log *slog.Logger) *commands.InternalTokenSource {
	t.Helper()
	s, err := commands.NewInternalTokenSource(commands.InternalTokenSourceDeps{
		Issuer: r.issuer, Keys: r.keys, Signer: adapterjose.Signer{}, Tx: mock.Tx{}, Audit: r.audit, Log: log,
		Now:   func() time.Time { return r.now },
		NewID: func() string { r.ids++; return fmt.Sprint("jti-", r.ids) },
	})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func payloadOf(t *testing.T, token string) (header, claims map[string]any) {
	t.Helper()
	parts := strings.Split(token, ".")
	dec := func(s string) map[string]any {
		raw, err := base64.RawURLEncoding.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	return dec(parts[0]), dec(parts[1])
}

func toJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// Issue33_U4: the internal token source. The claims and the header are those of a
// token of the client credentials grant. The token passes the verifier for the
// audience events and the scope events:event_type:register. Another audience or
// scope gives an error and no token. The token is the same until 30 s before exp.
// A log capture of the registration has no token text. Each token has one audit
// entry with no token text.
func TestIssue33_U4_InternalTokenSource(t *testing.T) {
	r := newTokenRig(t)
	var logs bytes.Buffer
	s := r.source(t, slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))

	tok, err := s.Token(ctx, "events", "events:event_type:register")
	if err != nil {
		t.Fatal(err)
	}
	header, claims := payloadOf(t, tok)
	if header["typ"] != domain.AccessTokenType || header["alg"] != "ES256" || header["kid"] != "k1" {
		t.Fatalf("header = %v", header)
	}
	want := map[string]any{
		"iss": r.issuer, "sub": "identity", "client_id": "identity", "principal_type": "service", "app": "identity",
		"aud": "events", "scope": "events:event_type:register", "jti": "jti-1",
	}
	for k, v := range want {
		if claims[k] != v {
			t.Errorf("claim %s = %v, want %v", k, claims[k], v)
		}
	}
	if exp, iat := claims["exp"].(float64), claims["iat"].(float64); exp-iat != float64(domain.AccessTokenLifetime/time.Second) {
		t.Errorf("lifetime = %v s", exp-iat)
	}
	p, err := r.verifier.Verify(ctx, tok)
	if err != nil {
		t.Fatalf("the verifier refuses the token: %v", err)
	}
	if p.ID != "identity" || len(p.Scopes) != 1 || p.Scopes[0] != "events:event_type:register" || p.Audience != "events" {
		t.Fatalf("principal = %+v", p)
	}

	// The audit entry: one entry, the grant internal, no token text.
	if len(r.audit.Audits) != 1 {
		t.Fatalf("audit entries = %+v", r.audit.Audits)
	}
	a := r.audit.Audits[0]
	if a.Action != commands.ActionTokenIssue || a.Result != "success" || a.Actor != "identity" ||
		a.Details["grant"] != "internal" || a.Details["clientId"] != "identity" || a.Details["audience"] != "events" ||
		a.Details["jti"] != "jti-1" || a.Details["expiresAt"] == nil {
		t.Fatalf("audit entry = %+v", a)
	}
	if scopes, _ := a.Details["scopes"].([]string); len(scopes) != 1 || scopes[0] != "events:event_type:register" {
		t.Fatalf("audit scopes = %v", a.Details["scopes"])
	}
	// Neither the audit entry nor the log has the token or its signature.
	sig := tok[strings.LastIndex(tok, ".")+1:]
	for _, text := range []string{logs.String(), toJSON(a)} {
		if strings.Contains(text, tok) || strings.Contains(text, sig) {
			t.Fatalf("token text in %q", text)
		}
	}

	// Another audience or scope: an error and no token, and no audit entry.
	for name, call := range map[string]func() (string, error){
		"audit audience": func() (string, error) { return s.Token(ctx, "audit", "events:event_type:register") },
		"other scope":    func() (string, error) { return s.Token(ctx, "events", "events:event:read") },
		"two scopes": func() (string, error) {
			return s.Token(ctx, "events", "events:event_type:register", "events:event:read")
		},
		"no scope": func() (string, error) { return s.Token(ctx, "events") },
	} {
		got, err := call()
		if !errors.Is(err, commands.ErrInternalTokenRefused) || got != "" {
			t.Errorf("%s: token %q, err %v", name, got, err)
		}
	}
	if len(r.audit.Audits) != 1 {
		t.Fatalf("a refused call wrote an audit entry: %+v", r.audit.Audits)
	}

	// The same token until 30 s before exp, then a new token and a new entry.
	r.now = r.now.Add(domain.AccessTokenLifetime - 31*time.Second)
	again, err := s.Token(ctx, "events", "events:event_type:register")
	if err != nil || again != tok || len(r.audit.Audits) != 1 {
		t.Fatalf("the token changed too early: same = %v, err = %v, entries = %d", again == tok, err, len(r.audit.Audits))
	}
	r.now = r.now.Add(2 * time.Second)
	fresh, err := s.Token(ctx, "events", "events:event_type:register")
	if err != nil || fresh == tok || len(r.audit.Audits) != 2 || r.audit.Audits[1].Details["jti"] != "jti-2" {
		t.Fatalf("no new token near the expiry: err = %v, entries = %+v", err, r.audit.Audits)
	}
}

// Issue33_U6: with an audit writer that fails, the source returns an error and no
// token. The next call tries again.
func TestIssue33_U6_AuditFailureGivesNoToken(t *testing.T) {
	r := newTokenRig(t)
	s := r.source(t, nil)
	r.audit.AuditErr = errors.New("audit down")
	tok, err := s.Token(ctx, "events", "events:event_type:register")
	if err == nil || tok != "" {
		t.Fatalf("token %q, err %v", tok, err)
	}
	r.audit.AuditErr = nil
	if tok, err = s.Token(ctx, "events", "events:event_type:register"); err != nil || tok == "" {
		t.Fatalf("second call: %q, %v", tok, err)
	}
	if len(r.audit.Audits) != 1 {
		t.Fatalf("entries = %+v", r.audit.Audits)
	}
}
