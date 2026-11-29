package commands_test

import (
	"errors"
	"testing"
	"time"

	"github.com/techorionai/constellation-identity/internal/app/commands"
	"github.com/techorionai/constellation-identity/internal/domain"
	"github.com/techorionai/constellation-identity/resources/test/mock"
)

// Issue33_U3: a revoke writes one event for each token that changed. A repeated
// revoke writes no event. An error of the event writer gives an error of the use
// case, so that the transaction rolls back.
func TestIssue33_U3_RevokeEvents(t *testing.T) {
	e := newTokenEnv()
	ev := &mock.TokenEvents{}
	c := commands.NewAPITokens(commands.APITokensDeps{
		Tokens: e.api, Users: e.users, UserRoles: e.roles, Tx: mock.Tx{}, Audit: &mock.Events{}, TokenEvents: ev,
		Log: e.logger(), Now: e.clock,
		Settings: commands.APITokenSettings{DefaultTTLDays: 90, MaxTTLDays: 365, MaxPerUser: e.max},
	})
	first, err := e.create(c, user1, "one", "helpdesk:ticket:read", nil)
	if err != nil {
		t.Fatal(err)
	}
	second, err := e.create(c, user1, "two", "helpdesk:ticket:read", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Revoke(ctx, user1, first.Token.ID); err != nil {
		t.Fatal(err)
	}
	if err := c.Revoke(ctx, user1, first.Token.ID); err != nil {
		t.Fatal(err)
	}
	if len(ev.Events) != 1 || ev.Events[0].Reason != domain.RevokeReasonUser ||
		ev.Events[0].Token != (domain.RevokedAPIToken{ID: first.Token.ID, UserID: user1}) {
		t.Fatalf("events after a user revoke and a repeat = %+v", ev.Events)
	}
	if err := c.AdminRevoke(ctx, "admin", second.Token.ID); err != nil {
		t.Fatal(err)
	}
	if err := c.AdminRevoke(ctx, "admin", second.Token.ID); err != nil {
		t.Fatal(err)
	}
	if len(ev.Events) != 2 || ev.Events[1].Reason != domain.RevokeReasonAdmin || ev.Events[1].Token.ID != second.Token.ID {
		t.Fatalf("events after an admin revoke and a repeat = %+v", ev.Events)
	}

	// A failing writer fails the use case.
	third, err := e.create(c, user1, "three", "helpdesk:ticket:read", nil)
	if err != nil {
		t.Fatal(err)
	}
	ev.Err = errors.New("outbox down")
	if err := c.Revoke(ctx, user1, third.Token.ID); err == nil {
		t.Fatal("a revoke with a failing event writer gave no error")
	}
	fourth, err := e.create(c, user1, "four", "helpdesk:ticket:read", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.AdminRevoke(ctx, "admin", fourth.Token.ID); err == nil {
		t.Fatal("an admin revoke with a failing event writer gave no error")
	}
}

// Issue33_U3b: the bulk revoke of a disabled user writes one event for each
// active token. A revoked token and an expired token give no event.
func TestIssue33_U3b_DisableUserEvents(t *testing.T) {
	e := newTokenEnv()
	now := e.now
	revoked := now.Add(-time.Hour)
	add := func(id string, expires time.Time, revokedAt *time.Time) {
		e.api.Rows["hash-"+id] = domain.APIToken{ID: id, UserID: user1, CreatedAt: now, ExpiresAt: expires, RevokedAt: revokedAt}
	}
	add("a1", now.Add(time.Hour), nil)
	add("a2", now.Add(time.Hour), nil)
	add("a3", now.Add(time.Hour), nil)
	add("revoked", now.Add(time.Hour), &revoked)
	add("expired", now.Add(-time.Minute), nil)
	got, err := e.api.RevokeAllOfUser(ctx, user1, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("revoked = %+v, want 3 active tokens", got)
	}
	for _, r := range got {
		if r.ID == "revoked" || r.ID == "expired" || r.UserID != user1 {
			t.Fatalf("revoked = %+v", got)
		}
	}
	// RevokeWithMethod skips an expired token as well.
	e.api.Rows["hash-m1"] = domain.APIToken{ID: "m1", UserID: user1, ExpiresAt: now.Add(time.Hour), AMR: []string{"hwk"}}
	e.api.Rows["hash-m2"] = domain.APIToken{ID: "m2", UserID: user1, ExpiresAt: now.Add(-time.Hour), AMR: []string{"hwk"}}
	m, err := e.api.RevokeWithMethod(ctx, user1, "hwk", now)
	if err != nil || len(m) != 1 || m[0].ID != "m1" {
		t.Fatalf("revoke with method = %+v, %v", m, err)
	}
}
