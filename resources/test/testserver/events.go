package testserver

import (
	"context"
	"encoding/base64"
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

// EventsRegistration is one registration that the test events service got.
type EventsRegistration struct {
	// App is the app of the path.
	App string
	// Body is the request body.
	Body json.RawMessage
	// Claims are the claims of the access token of the request. The token text
	// is never kept.
	Claims map[string]any
	// Scopes are the scopes of the verified token.
	Scopes []string
}

// EventsService is a test HTTP server that accepts the registration of event
// types like the events service does. It verifies the access token of each
// request against the JWKS of the identity server: the issuer, the audience
// events, the signature, and the time claims. It rejects a token that has no
// scope events:event_type:register, or that has another scope. It keeps the
// claims of the token, never the token text.
type EventsService struct {
	Server *httptest.Server

	mu       sync.Mutex
	verifier *jwt.Verifier
	status   int
	got      []EventsRegistration
	calls    int
	tokens   []string
}

// newEventsService starts the test events service for the issuer.
func newEventsService(t testing.TB, issuer string) *EventsService {
	t.Helper()
	s := &EventsService{}
	v, err := jwt.New(jwt.Config{
		Issuer: issuer, Audience: "events", JWKSURL: strings.TrimRight(issuer, "/") + "/.well-known/jwks.json",
		RefreshInterval: time.Minute, MinRefetchInterval: 100 * time.Millisecond, Leeway: 30 * time.Second,
		HTTPTimeout: 5 * time.Second, AllowInsecureHTTP: true,
	})
	if err != nil {
		t.Fatalf("testserver: events service verifier: %v", err)
	}
	s.verifier = v
	s.Server = httptest.NewServer(http.HandlerFunc(s.handle))
	t.Cleanup(func() { s.Server.Close(); v.Close() })
	return s
}

// SetStatus makes the service answer each request with the status and no
// verification. Status 0 turns the override off.
func (s *EventsService) SetStatus(status int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.status = status
}

// Calls returns the number of requests that the service got.
func (s *EventsService) Calls() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls
}

// Tokens returns the token texts that the service got. A test uses them to check
// that no log record and no audit entry of the identity service has a token text.
func (s *EventsService) Tokens() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.tokens...)
}

// SetAvailable is SetStatus(503) with false and SetStatus(0) with true.
func (s *EventsService) SetAvailable(ok bool) {
	if ok {
		s.SetStatus(0)
		return
	}
	s.SetStatus(http.StatusServiceUnavailable)
}

// Registrations returns the registrations that the service accepted.
func (s *EventsService) Registrations() []EventsRegistration {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]EventsRegistration(nil), s.got...)
}

// Types returns the event types of the last accepted registration of the app.
func (s *EventsService) Types(app string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, r := range s.got {
		if r.App != app {
			continue
		}
		var body struct {
			EventTypes []struct {
				Type string `json:"type"`
			} `json:"eventTypes"`
		}
		if json.Unmarshal(r.Body, &body) != nil {
			continue
		}
		out = out[:0]
		for _, et := range body.EventTypes {
			out = append(out, et.Type)
		}
	}
	return out
}

func (s *EventsService) handle(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.calls++
	status := s.status
	s.mu.Unlock()
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok {
		s.mu.Lock()
		s.tokens = append(s.tokens, tok)
		s.mu.Unlock()
	}
	if status != 0 {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"code":"test_status"}`))
		return
	}
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || r.Method != http.MethodPut || !strings.HasPrefix(r.URL.Path, "/v1/event-type-registrations/") {
		http.Error(w, "bad request", http.StatusUnauthorized)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	p, err := s.verifier.Verify(ctx, token)
	if err != nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	claims := decodeClaims(token)
	app := strings.TrimPrefix(r.URL.Path, "/v1/event-type-registrations/")
	scopeOK := len(p.Scopes) == 1 && p.Scopes[0] == "events:event_type:register"
	if p.Type != auth.PrincipalService || claims["app"] != app || !scopeOK {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	var parsed struct {
		EventTypes []json.RawMessage `json:"eventTypes"`
	}
	_ = json.Unmarshal(body, &parsed)
	s.mu.Lock()
	s.got = append(s.got, EventsRegistration{App: app, Body: body, Claims: claims, Scopes: p.Scopes})
	version := len(s.got)
	s.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"app": app, "version": version, "eventTypeCount": len(parsed.EventTypes),
		"registeredAt": time.Now().UTC().Format(time.RFC3339),
	})
}

// decodeClaims reads the payload of a JWT that the verifier accepted already.
func decodeClaims(token string) map[string]any {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil
	}
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	return m
}
