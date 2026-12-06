package emailservice_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/techorionai/constellation-platform-go/clients/email"

	"github.com/techorionai/constellation-identity/internal/adapters/emailservice"
	"github.com/techorionai/constellation-identity/internal/ports/invitemail"
)

type staticToken struct{}

func (staticToken) Token(context.Context, string, ...string) (string, error) {
	return "test-token", nil
}

// fakeService is an HTTP server that answers like the email service. The test
// uses the real email client against it.
type fakeService struct {
	srv    *httptest.Server
	mu     sync.Mutex
	status int
	body   string
	got    []map[string]any
	keys   []string
}

func newFakeService(t *testing.T) *fakeService {
	t.Helper()
	f := &fakeService{status: http.StatusAccepted, body: `{"id":"7b1f6a3e-0a5e-4a53-9a39-0d0a4e3d2c11","status":"queued"}`}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var m map[string]any
		_ = json.Unmarshal(raw, &m)
		f.mu.Lock()
		f.got = append(f.got, m)
		f.keys = append(f.keys, r.Header.Get("Idempotency-Key"))
		status, body := f.status, f.body
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeService) answer(status int, body string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.status, f.body = status, body
}

func newAdapter(t *testing.T, f *fakeService, fromName string) *emailservice.Adapter {
	t.Helper()
	c, err := email.New(email.Config{URL: f.srv.URL, Timeout: 5 * time.Second, AllowInsecureHTTP: true}, staticToken{}, []string{"email:message:send"})
	if err != nil {
		t.Fatal(err)
	}
	return emailservice.New(c, emailservice.Config{From: "identity@example.com", FromName: fromName, Issuer: "https://id.example.com"})
}

var testInvite = invitemail.Invite{
	To: "new@example.com", Name: `Ann <b>"x"</b>`, Link: "https://id.example.com/invite?token=abc_DEF-123&x=1",
	ExpiresAt: time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC), InviteID: "invite-1",
}

// Issue43_U10: the subject has no link. The text and the HTML have the link and
// the expiry time. The HTML escapes the name.
func TestIssue43_U10_Content(t *testing.T) {
	f := newFakeService(t)
	if err := newAdapter(t, f, "Constellation").Send(context.Background(), testInvite); err != nil {
		t.Fatal(err)
	}
	if len(f.got) != 1 {
		t.Fatalf("requests = %d", len(f.got))
	}
	m := f.got[0]
	content, _ := m["content"].(map[string]any)
	subject, _ := content["subject"].(string)
	text, _ := content["text"].(string)
	htmlBody, _ := content["html"].(string)
	if subject != "You are invited to id.example.com" || strings.Contains(subject, "token") {
		t.Fatalf("subject = %q", subject)
	}
	expires := "Wed, 09 Dec 2026 10:00:00 UTC"
	if !strings.Contains(text, testInvite.Link) || !strings.Contains(text, expires) || !strings.Contains(text, "ignore it") {
		t.Fatalf("text = %q", text)
	}
	if !strings.Contains(htmlBody, "token=abc_DEF-123&amp;x=1") || !strings.Contains(htmlBody, expires) {
		t.Fatalf("html = %q", htmlBody)
	}
	if strings.Contains(htmlBody, "<b>") || !strings.Contains(htmlBody, "Ann &lt;b&gt;&#34;x&#34;&lt;/b&gt;") {
		t.Fatalf("the HTML does not escape the name: %q", htmlBody)
	}
	if m["from"] != "identity@example.com" || m["fromName"] != "Constellation" {
		t.Fatalf("from = %v, fromName = %v", m["from"], m["fromName"])
	}
	if to, _ := m["to"].([]any); len(to) != 1 || to[0] != "new@example.com" {
		t.Fatalf("to = %v", m["to"])
	}
}

// Issue43_U11: the Idempotency-Key is the invite ID.
func TestIssue43_U11_IdempotencyKey(t *testing.T) {
	f := newFakeService(t)
	if err := newAdapter(t, f, "").Send(context.Background(), testInvite); err != nil {
		t.Fatal(err)
	}
	if len(f.keys) != 1 || f.keys[0] != "invite-1" {
		t.Fatalf("keys = %v", f.keys)
	}
	if _, ok := f.got[0]["fromName"]; ok {
		t.Fatal("an empty display name must not be sent")
	}
}

// Issue43_U12: the error mapping. The text has no link.
func TestIssue43_U12_ErrorMapping(t *testing.T) {
	tests := []struct {
		name   string
		status int
		body   string
		want   error
	}{
		{"sender not allowed", 422, `{"code":"sender_not_allowed"}`, invitemail.ErrSenderNotAllowed},
		{"401", 401, `{"code":"unauthorized"}`, invitemail.ErrRejected},
		{"403", 403, `{"code":"forbidden"}`, invitemail.ErrRejected},
		{"503", 503, `{"code":"unavailable"}`, invitemail.ErrUnavailable},
		{"other 4xx", 400, `{"code":"bad_request"}`, invitemail.ErrRejected},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFakeService(t)
			f.answer(tt.status, tt.body)
			err := newAdapter(t, f, "").Send(context.Background(), testInvite)
			if !errors.Is(err, tt.want) {
				t.Fatalf("err = %v, want %v", err, tt.want)
			}
			if strings.Contains(err.Error(), "token=") || strings.Contains(err.Error(), testInvite.Link) {
				t.Fatalf("the error has the link: %v", err)
			}
		})
	}
}

// Issue43_R5: a deadline error maps to ErrUnavailable.
func TestIssue43_R5_DeadlineExceeded(t *testing.T) {
	f := newFakeService(t)
	f.answer(202, `{"id":"7b1f6a3e-0a5e-4a53-9a39-0d0a4e3d2c11","status":"queued"}`)
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	err := newAdapter(t, f, "").Send(ctx, testInvite)
	if !errors.Is(err, invitemail.ErrUnavailable) {
		t.Fatalf("err = %v, want ErrUnavailable", err)
	}
}

// Issue43_U13: the status suppressed in a 202 answer gives ErrSuppressed.
func TestIssue43_U13_Suppressed(t *testing.T) {
	f := newFakeService(t)
	f.answer(202, `{"id":"7b1f6a3e-0a5e-4a53-9a39-0d0a4e3d2c11","status":"suppressed"}`)
	err := newAdapter(t, f, "").Send(context.Background(), testInvite)
	if !errors.Is(err, invitemail.ErrSuppressed) {
		t.Fatalf("err = %v", err)
	}
}
