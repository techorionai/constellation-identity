package testserver

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/techorionai/constellation-platform-go/auth"
	"github.com/techorionai/constellation-platform-go/auth/jwt"
)

// EmailSend is one send request that the test email service got.
type EmailSend struct {
	// Body is the request body.
	Body map[string]any
	// IdempotencyKey is the header Idempotency-Key.
	IdempotencyKey string
	// Claims are the claims of the access token of the request. The token text
	// is never kept in this record.
	Claims map[string]any
	// Scopes are the scopes of the verified token.
	Scopes []string
}

// EmailService is a test HTTP server that accepts a send like the email service
// does. It verifies the access token of each request against the JWKS of the
// identity server: the issuer, the audience email, the signature, and the time
// claims. It refuses a token with a scope other than email:message:send, and a
// token with an app other than identity. A test sets the answer of the service
// for the cases that the real service gives on request only with difficulty:
// 422 sender_not_allowed, and 202 with the status suppressed.
type EmailService struct {
	Server *httptest.Server

	mu       sync.Mutex
	verifier *jwt.Verifier
	status   int
	body     string
	sends    []EmailSend
	tokens   []string
}

// NewEmailService starts the test email service. It verifies the tokens of the
// identity server s.
func (s *Server) NewEmailService(t testing.TB) *EmailService {
	t.Helper()
	e := &EmailService{status: http.StatusAccepted}
	issuer := s.Config.Issuer
	v, err := jwt.New(jwt.Config{
		Issuer: issuer, Audience: "email", JWKSURL: strings.TrimRight(issuer, "/") + "/.well-known/jwks.json",
		RefreshInterval: time.Minute, MinRefetchInterval: 100 * time.Millisecond, Leeway: 30 * time.Second,
		HTTPTimeout: 5 * time.Second, AllowInsecureHTTP: true,
	})
	if err != nil {
		t.Fatalf("testserver: email service verifier: %v", err)
	}
	e.verifier = v
	e.Server = httptest.NewServer(http.HandlerFunc(e.handle))
	t.Cleanup(func() { e.Server.Close(); v.Close() })
	return e
}

// Answer sets the status and the JSON body of the next answers to a verified
// send. A status 0 gives 202 with the status queued.
func (e *EmailService) Answer(status int, body string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.status, e.body = status, body
}

// Suppressed makes the service answer 202 with the status suppressed.
func (e *EmailService) Suppressed() {
	e.Answer(http.StatusAccepted, `{"id":"7b1f6a3e-0a5e-4a53-9a39-0d0a4e3d2c11","status":"suppressed"}`)
}

// Reset makes the service answer 202 with the status queued.
func (e *EmailService) Reset() { e.Answer(0, "") }

// Sends returns the verified send requests, also those that got an error answer.
func (e *EmailService) Sends() []EmailSend {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]EmailSend(nil), e.sends...)
}

// Tokens returns the token texts that the service got. A test uses them to check
// that no log record has a token text.
func (e *EmailService) Tokens() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]string(nil), e.tokens...)
}

func (e *EmailService) handle(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || r.Method != http.MethodPost || r.URL.Path != "/v1/messages" {
		http.Error(w, "bad request", http.StatusUnauthorized)
		return
	}
	e.mu.Lock()
	e.tokens = append(e.tokens, token)
	e.mu.Unlock()
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	p, err := e.verifier.Verify(ctx, token)
	if err != nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	claims := decodeClaims(token)
	scopeOK := len(p.Scopes) == 1 && p.Scopes[0] == "email:message:send"
	if p.Type != auth.PrincipalService || claims["app"] != "identity" || !scopeOK {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	var parsed map[string]any
	_ = json.Unmarshal(body, &parsed)
	e.mu.Lock()
	e.sends = append(e.sends, EmailSend{Body: parsed, IdempotencyKey: r.Header.Get("Idempotency-Key"), Claims: claims, Scopes: p.Scopes})
	status, answer := e.status, e.body
	e.mu.Unlock()
	if status == 0 {
		status = http.StatusAccepted
	}
	if answer == "" {
		answer = `{"id":"7b1f6a3e-0a5e-4a53-9a39-0d0a4e3d2c11","status":"queued"}`
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(answer))
}
