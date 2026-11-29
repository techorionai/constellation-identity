package commands_test

import (
	"errors"
	"strings"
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

// Issue33_U3c (R4): an error of the event writer ends the transaction of each
// revoke path of the use cases with an error, so that the transaction rolls
// back. The revoke of a user that an admin disables is a bulk path.
func TestIssue33_U3c_RollbackOnEventError(t *testing.T) {
	t.Run("owner and admin revoke", func(t *testing.T) {
		e := newTokenEnv()
		state := &mock.TxState{}
		ev := &mock.TokenEvents{}
		c := commands.NewAPITokens(commands.APITokensDeps{
			Tokens: e.api, Users: e.users, UserRoles: e.roles, Tx: mock.RollbackTx{State: state}, Audit: &mock.Events{}, TokenEvents: ev,
			Log: e.logger(), Now: e.clock,
			Settings: commands.APITokenSettings{DefaultTTLDays: 90, MaxTTLDays: 365, MaxPerUser: e.max},
		})
		one, err := e.create(c, user1, "one", "helpdesk:ticket:read", nil)
		if err != nil {
			t.Fatal(err)
		}
		two, err := e.create(c, user1, "two", "helpdesk:ticket:read", nil)
		if err != nil {
			t.Fatal(err)
		}
		before := *state
		ev.Err = errors.New("outbox down")
		if err := c.Revoke(ctx, user1, one.Token.ID); err == nil {
			t.Fatal("revoke gave no error")
		}
		if err := c.AdminRevoke(ctx, "admin", two.Token.ID); err == nil {
			t.Fatal("admin revoke gave no error")
		}
		if state.Rollbacks != before.Rollbacks+2 || state.Commits != before.Commits {
			t.Fatalf("transactions = %+v, before %+v, want 2 more rollbacks and no commit", *state, before)
		}
	})
	t.Run("disable a user", func(t *testing.T) {
		e := newEnv()
		e.addUser("a", "a@example.com", domain.UserActive, "x")
		e.addUser("b", "b@example.com", domain.UserActive, "x")
		_, _ = e.roles.Assign(ctx, "b", domain.AdminRole, domain.AssignmentAPI)
		e.roles.Perms[domain.AdminRole] = []string{domain.AdminPermission}
		api := mock.NewAPITokens(e.users)
		now := time.Now()
		api.Rows["h1"] = domain.APIToken{ID: "t1", UserID: "a", CreatedAt: now, ExpiresAt: now.Add(time.Hour)}
		state := &mock.TxState{}
		ev := &mock.TokenEvents{Err: errors.New("outbox down")}
		a := commands.NewAdmin(commands.AdminDeps{
			Users: e.users, UserRoles: e.roles, Sessions: e.sessions, Tokens: e.tokens, APITokens: api, Lock: noLock{},
			Tx: mock.RollbackTx{State: state}, Audit: &mock.Events{}, TokenEvents: ev, Now: e.clock,
		})
		disabled := true
		if _, err := a.UpdateUser(ctx, "actor", "a", nil, &disabled); err == nil {
			t.Fatal("disable gave no error")
		}
		if state.Rollbacks != 1 || state.Commits != 0 {
			t.Fatalf("transactions = %+v, want 1 rollback", *state)
		}
	})
}

// Issue33_U3d (R10): a use case with no event writer is a wiring error. A
// revoke gives an error and does not pass with no event.
func TestIssue33_U3d_NoWriterIsAnError(t *testing.T) {
	e := newTokenEnv()
	withWriter := commands.NewAPITokens(commands.APITokensDeps{
		Tokens: e.api, Users: e.users, UserRoles: e.roles, Tx: mock.Tx{}, Audit: &mock.Events{}, TokenEvents: &mock.TokenEvents{},
		Log: e.logger(), Now: e.clock,
		Settings: commands.APITokenSettings{DefaultTTLDays: 90, MaxTTLDays: 365, MaxPerUser: e.max},
	})
	created, err := e.create(withWriter, user1, "one", "helpdesk:ticket:read", nil)
	if err != nil {
		t.Fatal(err)
	}
	noWriter := commands.NewAPITokens(commands.APITokensDeps{
		Tokens: e.api, Users: e.users, UserRoles: e.roles, Tx: mock.Tx{}, Audit: &mock.Events{},
		Log: e.logger(), Now: e.clock,
		Settings: commands.APITokenSettings{DefaultTTLDays: 90, MaxTTLDays: 365, MaxPerUser: e.max},
	})
	if err := noWriter.Revoke(ctx, user1, created.Token.ID); err == nil || !strings.Contains(err.Error(), "no token event writer") {
		t.Fatalf("revoke with no writer = %v, want the wiring error", err)
	}
}

// Issue33_U3e (R5): the revoke of a token that expired gives no event, as the
// bulk paths. The revoke of an active token gives one event.
func TestIssue33_U3e_ExpiredTokenGivesNoEvent(t *testing.T) {
	e := newTokenEnv()
	ev := &mock.TokenEvents{}
	c := commands.NewAPITokens(commands.APITokensDeps{
		Tokens: e.api, Users: e.users, UserRoles: e.roles, Tx: mock.Tx{}, Audit: &mock.Events{}, TokenEvents: ev,
		Log: e.logger(), Now: e.clock,
		Settings: commands.APITokenSettings{DefaultTTLDays: 90, MaxTTLDays: 365, MaxPerUser: e.max},
	})
	const first, second = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"
	for h, id := range map[string]string{"h1": first, "h2": second} {
		e.api.Rows[h] = domain.APIToken{ID: id, UserID: user1, CreatedAt: e.now.Add(-time.Hour), ExpiresAt: e.now.Add(-time.Minute)}
	}
	if err := c.Revoke(ctx, user1, first); err != nil {
		t.Fatal(err)
	}
	if err := c.AdminRevoke(ctx, "admin", second); err != nil {
		t.Fatal(err)
	}
	if len(ev.Events) != 0 {
		t.Fatalf("events = %+v, want none for an expired token", ev.Events)
	}
}
