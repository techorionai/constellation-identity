//go:build integration

package services_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/techorionai/constellation-platform-go/auth"
	"github.com/techorionai/constellation-platform-go/auth/introspect"
	outboxpg "github.com/techorionai/constellation-platform-go/outbox/postgres"

	"github.com/techorionai/constellation-identity/internal/config"
	"github.com/techorionai/constellation-identity/internal/services"
	"github.com/techorionai/constellation-identity/resources/test/mock"
	"github.com/techorionai/constellation-identity/resources/test/oidcprovider"
	"github.com/techorionai/constellation-identity/resources/test/testserver"
	swa "github.com/techorionai/constellation-identity/resources/test/webauthn"
)

const revokedType = "identity.api_token.revoked"

// seedToken inserts an API token row with the given amr and expiry. A test uses
// it for the tokens of sessions that are hard to make with the API.
func (f *fixture) seedToken(userID, name string, amr []string, expiresAt time.Time) string {
	f.t.Helper()
	var id string
	err := f.a.Pool(f.t).QueryRow(ctx, `
		INSERT INTO api_tokens (id, token_hash, user_id, name, scope, created_at, expires_at, amr)
		VALUES (gen_random_uuid(), $1, $2, $3, 'demo:ticket:read', $4, $5, $6) RETURNING id::text`,
		"seed-hash-"+name+"-"+userID, userID, name, f.clock.Now().Add(-time.Hour), expiresAt, amr).Scan(&id)
	if err != nil {
		f.t.Fatalf("seed token: %v", err)
	}
	return id
}

// revokeEventsOf returns the revoke events of the tokens, after the relay moved
// the outbox rows to the stream. A token ID that is not in the list is not in
// the result.
func (f *fixture) revokeEventsOf(r *testserver.EventsReader, ids ...string) []testserver.StreamEvent {
	f.t.Helper()
	f.a.WaitEventsRelayed(f.t)
	var out []testserver.StreamEvent
	for _, ev := range r.OfType(f.t, revokedType) {
		if slices.Contains(ids, strings.TrimPrefix(ev.Subject, "api-tokens/")) {
			out = append(out, ev)
		}
	}
	return out
}

// withBrokenOutbox renames the event outbox table for the call of fn and
// renames it back. A write to the outbox fails while fn runs.
func (f *fixture) withBrokenOutbox(fn func()) {
	f.t.Helper()
	pool := f.a.Pool(f.t)
	if _, err := pool.Exec(ctx, `ALTER TABLE platform_outbox RENAME TO platform_outbox_gone`); err != nil {
		f.t.Fatal(err)
	}
	defer func() {
		if _, err := pool.Exec(ctx, `ALTER TABLE platform_outbox_gone RENAME TO platform_outbox`); err != nil {
			f.t.Fatal(err)
		}
	}()
	fn()
}

func checkRevoked(t *testing.T, ev testserver.StreamEvent, tokenID, userID, reason, actor, actorType string) {
	t.Helper()
	if ev.Source != "/identity" || ev.Type != revokedType || ev.Subject != "api-tokens/"+tokenID {
		t.Fatalf("event = %+v", ev)
	}
	if ev.Data["tokenId"] != tokenID || ev.Data["userId"] != userID || ev.Data["reason"] != reason || len(ev.Data) != 3 {
		t.Fatalf("data = %v, want token %s, user %s, reason %s", ev.Data, tokenID, userID, reason)
	}
	if actor != "" && ev.Actor != actor {
		t.Fatalf("actor = %q, want %q", ev.Actor, actor)
	}
	if ev.ActorType != actorType {
		t.Fatalf("actortype = %q, want %q", ev.ActorType, actorType)
	}
}

func countReasons(evs []testserver.StreamEvent) map[string]int {
	out := map[string]int{}
	for _, ev := range evs {
		out[fmt.Sprint(ev.Data["reason"])]++
	}
	return out
}

func TestIssue33Integration(t *testing.T) {
	observability()
	h := &harness{env: testserver.NewEnv(t), ledger: &secretLedger{}, masterKey: testserver.MasterKey(t)}
	p := oidcprovider.Start(t)
	f := newFixture(t, h, mfaOptions(
		testserver.WithConfigure(func(c *config.Config) { c.APIToken.MaxPerUser = 5 }),
		testserver.WithIdp(testserver.IdpSettings{Provider: p, Google: true}))...)
	r := newIdpRig(f, p)
	events := h.env.NewEventsReader(t)
	admin := f.adminToken(apiAdminScopes + " identity:mfa:reset identity:mfa:read")
	const demoRole = "demo:agent"
	adminID := f.userID("admin@example.com")

	// I1: the outbox table exists on an empty database. A second start on the same
	// database runs no migration again. The second server uses its own database,
	// because a start without the clients file of the fixture removes its clients.
	t.Run("I1_migration", func(t *testing.T) {
		first := h.start(t)
		var reg *string
		if err := first.Pool(t).QueryRow(ctx, `SELECT to_regclass($1)::text`, outboxpg.Table).Scan(&reg); err != nil || reg == nil {
			t.Fatalf("the table %s does not exist: %v", outboxpg.Table, err)
		}
		count := func() int {
			var n int
			if err := first.Pool(t).QueryRow(ctx, `SELECT count(*) FROM `+outboxpg.MigrationsTable).Scan(&n); err != nil {
				t.Fatal(err)
			}
			return n
		}
		before := count()
		if before == 0 {
			t.Fatal("no outbox migration is recorded")
		}
		db := first.DB
		first.Stop()
		second := h.start(t, testserver.WithDB(db))
		if got := count(); got != before {
			t.Fatalf("migration rows: %d before, %d after the second start", before, got)
		}
		second.Stop()
	})

	// I2: the owner revokes a token. One event. A second revoke gives no event.
	t.Run("I2_owner_revoke", func(t *testing.T) {
		id, access := f.apiUser(admin, "i33-owner", demoRole)
		tid, value := f.mustCreate(access, "owned", "demo:ticket:read")
		if resp, _ := f.a.Do(t, http.MethodDelete, "/v1/me/api-tokens/"+tid, access, ""); resp.StatusCode != http.StatusNoContent {
			t.Fatalf("revoke: %d", resp.StatusCode)
		}
		got := f.revokeEventsOf(events, tid)
		if len(got) != 1 {
			t.Fatalf("events = %+v", got)
		}
		checkRevoked(t, got[0], tid, id, "user", id, "user")
		if strings.Contains(got[0].Raw, value) || strings.Contains(got[0].Raw, "cpat_") {
			t.Fatal("the event has the token value")
		}
		if resp, _ := f.a.Do(t, http.MethodDelete, "/v1/me/api-tokens/"+tid, access, ""); resp.StatusCode != http.StatusNoContent {
			t.Fatalf("second revoke: %d", resp.StatusCode)
		}
		// A token of another user gives 404 and no event.
		_, otherAccess := f.apiUser(admin, "i33-other", demoRole)
		if resp, _ := f.a.Do(t, http.MethodDelete, "/v1/me/api-tokens/"+tid, otherAccess, ""); resp.StatusCode != http.StatusNotFound {
			t.Fatalf("revoke of another user: %d", resp.StatusCode)
		}
		if got := f.revokeEventsOf(events, tid); len(got) != 1 {
			t.Fatalf("events after a repeat = %+v", got)
		}
	})

	// I3: an admin revokes a token.
	t.Run("I3_admin_revoke", func(t *testing.T) {
		id, access := f.apiUser(admin, "i33-adminrev", demoRole)
		tid, _ := f.mustCreate(access, "t", "demo:ticket:read")
		if resp, b := f.a.Do(t, http.MethodDelete, "/v1/api-tokens/"+tid, admin, ""); resp.StatusCode != http.StatusNoContent {
			t.Fatalf("admin revoke: %d %s", resp.StatusCode, b)
		}
		got := f.revokeEventsOf(events, tid)
		if len(got) != 1 {
			t.Fatalf("events = %+v", got)
		}
		checkRevoked(t, got[0], tid, id, "admin", adminID, "user")
	})

	// I4: an admin disables a user with 3 active tokens, 1 revoked token, and 1
	// expired token.
	t.Run("I4_disable_user", func(t *testing.T) {
		id, access := f.apiUser(admin, "i33-disable", demoRole)
		var active []string
		for i := range 3 {
			tid, _ := f.mustCreate(access, fmt.Sprint("active", i), "demo:ticket:read")
			active = append(active, tid)
		}
		revokedID, _ := f.mustCreate(access, "revoked", "demo:ticket:read")
		if resp, _ := f.a.Do(t, http.MethodDelete, "/v1/me/api-tokens/"+revokedID, access, ""); resp.StatusCode != http.StatusNoContent {
			t.Fatalf("revoke: %d", resp.StatusCode)
		}
		expiredID := f.seedToken(id, "expired", []string{"pwd"}, f.clock.Now().Add(-time.Minute))
		if resp, m := f.api(admin, http.MethodPatch, "/v1/users/"+id, map[string]any{"disabled": true}); resp.StatusCode != http.StatusOK {
			t.Fatalf("disable: %d %v", resp.StatusCode, m)
		}
		all := f.revokeEventsOf(events, append(slices.Clone(active), revokedID, expiredID)...)
		disabled := 0
		for _, ev := range all {
			tid := strings.TrimPrefix(ev.Subject, "api-tokens/")
			switch {
			case slices.Contains(active, tid):
				checkRevoked(t, ev, tid, id, "user_disabled", adminID, "user")
				disabled++
			case tid == revokedID && ev.Data["reason"] == "user":
			default:
				t.Fatalf("unexpected event %+v", ev)
			}
		}
		if disabled != 3 || len(all) != 4 {
			t.Fatalf("events = %v", countReasons(all))
		}
	})

	// I5a: a user removes a passkey. The tokens of the hwk method end. The
	// expired token and the token of the password session give no event.
	t.Run("I5a_passkey_removal", func(t *testing.T) {
		u := f.newPasskeyUser("i33-passkey@example.com", swa.ES256, demoRole)
		apiScope := passkeyScope + " identity:api_token:manage_own"
		hwk := f.passkeyToken(u, apiScope)
		hwkID, _ := f.mustCreate(hwk, "hwk token", "demo:ticket:read")
		pwdID := f.seedToken(u.id, "pwd token", []string{"pwd"}, f.clock.Now().Add(time.Hour))
		expiredID := f.seedToken(u.id, "hwk expired", []string{"hwk"}, f.clock.Now().Add(-time.Minute))
		resp, _ := u.web.PostForm(t, "/account/passkeys/"+f.passkeyIDs(u.id)[0]+"/remove", nil)
		status(t, resp, http.StatusSeeOther, "remove the passkey")
		got := f.revokeEventsOf(events, hwkID, pwdID, expiredID)
		if len(got) != 1 {
			t.Fatalf("events = %+v", got)
		}
		checkRevoked(t, got[0], hwkID, u.id, "login_method_removed", u.id, "user")
	})

	// I5c: the subcommand reset-mfa runs while the service runs. It writes the
	// rows in its transaction. The relay of the service publishes them. The actor
	// is the identity service.
	t.Run("I5c_subcommand_reset_mfa", func(t *testing.T) {
		id := f.newUser(admin, "i33-cli@example.com", userPassword, demoRole)
		a1 := f.seedToken(id, "hwk 1", []string{"hwk"}, f.clock.Now().Add(time.Hour))
		a2 := f.seedToken(id, "hwk 2", []string{"hwk"}, f.clock.Now().Add(time.Hour))
		expired := f.seedToken(id, "hwk expired", []string{"hwk"}, f.clock.Now().Add(-time.Minute))
		// R4: with a broken outbox, the subcommand fails and revokes no token.
		f.withBrokenOutbox(func() {
			if err := services.ResetMFA(ctx, f.a.Config, "i33-cli@example.com", discardLog()); err == nil {
				t.Fatal("reset-mfa with a broken outbox gave no error")
			}
		})
		if n := f.countWhere(`SELECT count(*) FROM api_tokens WHERE user_id = $1 AND revoked_at IS NOT NULL`, id); n != 0 {
			t.Fatalf("revoked tokens after a failed reset = %d, want 0", n)
		}
		// No audit or event row of this user exists before the subcommand.
		if err := services.ResetMFA(ctx, f.a.Config, "i33-cli@example.com", discardLog()); err != nil {
			t.Fatal(err)
		}
		if n := f.countWhere(`SELECT count(*) FROM api_tokens WHERE user_id = $1 AND revoked_at IS NOT NULL`, id); n != 2 {
			t.Fatalf("revoked tokens = %d", n)
		}
		got := f.revokeEventsOf(events, a1, a2, expired)
		if len(got) != 2 {
			t.Fatalf("events = %+v", got)
		}
		for _, ev := range got {
			checkRevoked(t, ev, strings.TrimPrefix(ev.Subject, "api-tokens/"), id, "login_method_removed", "identity", "service")
		}
		// The rows are in the outbox of the database with a payload, so the write was
		// in the transaction of the subcommand: one row for each event.
		if n := f.countWhere(`SELECT count(*) FROM platform_outbox WHERE payload->>'type' = $1 AND payload->'data'->>'userId' = $2`, revokedType, id); n != 2 {
			t.Fatalf("outbox rows = %d", n)
		}
	})

	// I5d: an identity link is removed. The fed tokens end.
	t.Run("I5d_identity_link_removal", func(t *testing.T) {
		const email = "i33-link@example.com"
		id, web := f.userWithPassword(email, demoRole)
		login := google("g-i33", email)
		r.link(web, "google", login)
		attacker := f.a.NewWeb()
		fed := r.fedTokens(attacker, "google", login, linkScope+" offline_access")
		fedID, _ := f.mustCreate(fed.AccessToken, "fed token", "demo:ticket:read")
		pwdID := f.seedToken(id, "pwd token", []string{"pwd"}, f.clock.Now().Add(time.Hour))
		expiredID := f.seedToken(id, "fed expired", []string{"fed"}, f.clock.Now().Add(-time.Minute))
		fresh, _ := f.login(email, userPassword, "admin-ui", adminRedirect, linkScope)
		resp, _ := f.api(fresh.AccessToken, http.MethodDelete, "/v1/me/identity-links/google", nil)
		status(t, resp, http.StatusNoContent, "remove the link")
		got := f.revokeEventsOf(events, fedID, pwdID, expiredID)
		if len(got) != 1 {
			t.Fatalf("events = %+v", got)
		}
		checkRevoked(t, got[0], fedID, id, "identity_link_removed", id, "user")
	})

	// A failure of the event outbox fails the revoke and rolls it back.
	t.Run("rollback_with_the_event_write", func(t *testing.T) {
		id, access := f.apiUser(admin, "i33-rollback", demoRole)
		tid, _ := f.mustCreate(access, "t", "demo:ticket:read")
		pool := f.a.Pool(t)
		if _, err := pool.Exec(ctx, `ALTER TABLE platform_outbox RENAME TO platform_outbox_gone`); err != nil {
			t.Fatal(err)
		}
		resp, _ := f.a.Do(t, http.MethodDelete, "/v1/me/api-tokens/"+tid, access, "")
		_, rerr := pool.Exec(ctx, `ALTER TABLE platform_outbox_gone RENAME TO platform_outbox`)
		if rerr != nil {
			t.Fatal(rerr)
		}
		if resp.StatusCode < 500 {
			t.Fatalf("revoke with a broken outbox: %d, want a server error", resp.StatusCode)
		}
		if f.countWhere(`SELECT count(*) FROM api_tokens WHERE id = $1 AND revoked_at IS NULL`, tid) != 1 {
			t.Fatal("the token is revoked, but the event is not written")
		}
		_ = id
	})

	// R5: the revoke of a token that expired and is not revoked gives no event, as
	// the bulk paths. The API does not give an error.
	t.Run("expired_token_revoke_gives_no_event", func(t *testing.T) {
		id, _ := f.apiUser(admin, "i33-expired", demoRole)
		expiredID := f.seedToken(id, "expired single", []string{"pwd"}, f.clock.Now().Add(-time.Minute))
		if resp, b := f.a.Do(t, http.MethodDelete, "/v1/api-tokens/"+expiredID, admin, ""); resp.StatusCode != http.StatusNoContent {
			t.Fatalf("admin revoke of an expired token: %d %s", resp.StatusCode, b)
		}
		if got := f.revokeEventsOf(events, expiredID); len(got) != 0 {
			t.Fatalf("events = %+v, want none for an expired token", got)
		}
	})

	// R4: a failure of the event outbox rolls back each bulk revoke path. The
	// token stays active, and the other change of the transaction does not stay.
	t.Run("rollback_disable_user", func(t *testing.T) {
		id, access := f.apiUser(admin, "i33-rb-disable", demoRole)
		tid, _ := f.mustCreate(access, "t", "demo:ticket:read")
		f.withBrokenOutbox(func() {
			resp, _ := f.api(admin, http.MethodPatch, "/v1/users/"+id, map[string]any{"disabled": true})
			if resp.StatusCode < 500 {
				t.Fatalf("disable with a broken outbox: %d, want a server error", resp.StatusCode)
			}
		})
		if f.countWhere(`SELECT count(*) FROM api_tokens WHERE id = $1 AND revoked_at IS NULL`, tid) != 1 {
			t.Fatal("the token is revoked, but the event is not written")
		}
		if f.countWhere(`SELECT count(*) FROM users WHERE id = $1 AND status = 'active'`, id) != 1 {
			t.Fatal("the user is disabled, but the transaction failed")
		}
	})
	t.Run("rollback_passkey_removal", func(t *testing.T) {
		u := f.newPasskeyUser("i33-rb-passkey@example.com", swa.ES256, demoRole)
		hwk := f.passkeyToken(u, passkeyScope+" identity:api_token:manage_own")
		hwkID, _ := f.mustCreate(hwk, "hwk token", "demo:ticket:read")
		before := len(f.passkeyIDs(u.id))
		f.withBrokenOutbox(func() {
			resp, _ := u.web.PostForm(t, "/account/passkeys/"+f.passkeyIDs(u.id)[0]+"/remove", nil)
			if resp.StatusCode < 500 {
				t.Fatalf("passkey removal with a broken outbox: %d, want a server error", resp.StatusCode)
			}
		})
		if f.countWhere(`SELECT count(*) FROM api_tokens WHERE id = $1 AND revoked_at IS NULL`, hwkID) != 1 {
			t.Fatal("the token is revoked, but the event is not written")
		}
		if got := len(f.passkeyIDs(u.id)); got != before {
			t.Fatalf("passkeys = %d, want %d: the removal must roll back", got, before)
		}
	})
	t.Run("rollback_identity_link_removal", func(t *testing.T) {
		const email = "i33-rb-link@example.com"
		id, web := f.userWithPassword(email, demoRole)
		login := google("g-i33-rb", email)
		r.link(web, "google", login)
		fedTok := r.fedTokens(f.a.NewWeb(), "google", login, linkScope+" offline_access")
		fedID, _ := f.mustCreate(fedTok.AccessToken, "fed token", "demo:ticket:read")
		fresh, _ := f.login(email, userPassword, "admin-ui", adminRedirect, linkScope)
		f.withBrokenOutbox(func() {
			resp, _ := f.api(fresh.AccessToken, http.MethodDelete, "/v1/me/identity-links/google", nil)
			if resp.StatusCode < 500 {
				t.Fatalf("link removal with a broken outbox: %d, want a server error", resp.StatusCode)
			}
		})
		if f.countWhere(`SELECT count(*) FROM api_tokens WHERE id = $1 AND revoked_at IS NULL`, fedID) != 1 {
			t.Fatal("the token is revoked, but the event is not written")
		}
		if f.countWhere(`SELECT count(*) FROM identity_links WHERE user_id = $1 AND provider = 'google'`, id) != 1 {
			t.Fatal("the link is removed, but the transaction failed")
		}
	})

	// I7: the registration with the events service. The catalog has the type.
	// Each internal token has one audit entry with the details of D7 and no token
	// text.
	t.Run("I7_registration", func(t *testing.T) {
		deadline := time.Now().Add(10 * time.Second)
		for len(f.a.Events.Registrations()) == 0 && time.Now().Before(deadline) {
			time.Sleep(20 * time.Millisecond)
		}
		regs := f.a.Events.Registrations()
		if len(regs) == 0 {
			t.Fatal("no registration")
		}
		if types := f.a.Events.Types("identity"); len(types) != 1 || types[0] != revokedType {
			t.Fatalf("types = %v", types)
		}
		first := regs[0]
		if first.App != "identity" || first.Claims["aud"] != "events" || first.Claims["sub"] != "identity" ||
			first.Claims["scope"] != "events:event_type:register" || first.Claims["app"] != "identity" {
			t.Fatalf("registration = %+v", first)
		}
		entries := f.a.audit.Wait(t, len(f.a.Events.Tokens()), func(r testserver.AuditRecord) bool {
			return r.Data.Action == "identity:token:issue" && r.Data.Details["grant"] == "internal"
		})
		if len(entries) == 0 {
			t.Fatal("no audit entry of the internal token")
		}
		for _, e := range entries {
			d := e.Data.Details
			if e.Actor != "identity" || e.ActorType != "service" || d["clientId"] != "identity" || d["audience"] != "events" ||
				d["jti"] == nil || d["expiresAt"] == nil || fmt.Sprint(d["scopes"]) != "[events:event_type:register]" {
				t.Fatalf("entry = %s", e.Raw)
			}
		}
		// No token text in the audit stream, the event stream, or the log.
		raw := f.a.logs.Text()
		for _, rec := range f.a.audit.All(t) {
			raw += rec.Raw
		}
		for _, ev := range events.All(t) {
			raw += ev.Raw
		}
		for _, tok := range f.a.Events.Tokens() {
			if strings.Contains(raw, tok) || strings.Contains(raw, tok[strings.LastIndex(tok, ".")+1:]) {
				t.Fatal("a log record, an audit entry, or an event has the internal token")
			}
		}
		// The client ID identity is reserved: no client row has it.
		if f.countWhere(`SELECT count(*) FROM clients WHERE id = 'identity'`) != 0 {
			t.Fatal("a client row has the reserved ID")
		}
	})

	// I5b: an admin resets the MFA of a user through the admin API.
	t.Run("I5b_admin_mfa_reset", func(t *testing.T) {
		// The reset needs a fresh MFA login of the admin. The admin gets TOTP, so
		// this test runs last. A password login of the admin does not work after it.
		gAdmin := f.newMFAAdmin()
		mfaTok := f.adminMFAToken(gAdmin, adminMFAScopes)
		id := f.newUser(mfaTok, "i33-reset@example.com", userPassword, demoRole)
		a1 := f.seedToken(id, "hwk 1", []string{"hwk"}, f.clock.Now().Add(time.Hour))
		a2 := f.seedToken(id, "hwk 2", []string{"hwk", "pwd"}, f.clock.Now().Add(time.Hour))
		other := f.seedToken(id, "pwd", []string{"pwd"}, f.clock.Now().Add(time.Hour))
		expired := f.seedToken(id, "hwk expired", []string{"hwk"}, f.clock.Now().Add(-time.Minute))
		// R4: with a broken outbox, the reset fails and revokes no token.
		f.withBrokenOutbox(func() {
			if resp, _ := f.api(mfaTok, http.MethodDelete, "/v1/users/"+id+"/mfa", nil); resp.StatusCode < 500 {
				t.Fatalf("reset with a broken outbox: %d, want a server error", resp.StatusCode)
			}
		})
		if n := f.countWhere(`SELECT count(*) FROM api_tokens WHERE user_id = $1 AND revoked_at IS NOT NULL`, id); n != 0 {
			t.Fatalf("revoked tokens after a failed reset = %d, want 0", n)
		}
		if resp, m := f.api(mfaTok, http.MethodDelete, "/v1/users/"+id+"/mfa", nil); resp.StatusCode != http.StatusNoContent {
			t.Fatalf("reset: %d %v", resp.StatusCode, m)
		}
		got := f.revokeEventsOf(events, a1, a2, other, expired)
		if len(got) != 2 {
			t.Fatalf("events = %+v", got)
		}
		for _, ev := range got {
			tid := strings.TrimPrefix(ev.Subject, "api-tokens/")
			if tid != a1 && tid != a2 {
				t.Fatalf("event for %s", tid)
			}
			checkRevoked(t, ev, tid, id, "login_method_removed", adminID, "user")
		}
	})
}

// I6: Valkey is not available at the revoke. The revoke works. The relay
// publishes the event after Valkey is back.
func TestIssue33ValkeyDownIntegration(t *testing.T) {
	observability()
	h := &harness{env: testserver.NewEnv(t), ledger: &secretLedger{}, masterKey: testserver.MasterKey(t)}
	f := newFixture(t, h, mfaOptions(
		testserver.WithConfigure(func(c *config.Config) { c.APIToken.MaxPerUser = 5 }),
		testserver.WithRateLimiter(&mock.RateLimiter{}))...)
	events := h.env.NewEventsReader(t)
	admin := f.adminToken(apiAdminScopes)
	id, access := f.apiUser(admin, "i33-vkdown", "demo:agent")
	tid, _ := f.mustCreate(access, "t", "demo:ticket:read")

	vk := h.env.VK.Admin(t)
	user := f.a.Config.Valkey.Username
	do := func(args ...string) {
		t.Helper()
		if err := vk.Do(ctx, vk.B().Arbitrary(args[0]).Args(args[1:]...).Build()).Error(); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
	}
	// The user of the service cannot log in and its connections end.
	do("ACL", "SETUSER", user, "off")
	do("CLIENT", "KILL", "USER", user)
	resp, _ := f.a.Do(t, http.MethodDelete, "/v1/me/api-tokens/"+tid, access, "")
	if resp.StatusCode != http.StatusNoContent {
		do("ACL", "SETUSER", user, "on")
		t.Fatalf("revoke with Valkey down: %d", resp.StatusCode)
	}
	time.Sleep(500 * time.Millisecond)
	if n := len(events.OfType(t, revokedType)); n != 0 {
		do("ACL", "SETUSER", user, "on")
		t.Fatalf("events while Valkey is down: %d", n)
	}
	if n := f.countWhere(`SELECT count(*) FROM platform_outbox WHERE published_at IS NULL AND payload->>'type' = $1`, revokedType); n != 1 {
		do("ACL", "SETUSER", user, "on")
		t.Fatalf("unpublished rows = %d", n)
	}
	do("ACL", "SETUSER", user, "on")
	got := f.revokeEventsOf(events, tid)
	if len(got) != 1 {
		t.Fatalf("events after Valkey is back = %+v", got)
	}
	checkRevoked(t, got[0], tid, id, "user", id, "user")
}

// I8: the events service is not available at the start. Identity is ready at
// once. The registration succeeds when the events service is back.
func TestIssue33EventsServiceDownIntegration(t *testing.T) {
	observability()
	h := &harness{env: testserver.NewEnv(t), ledger: &secretLedger{}, masterKey: testserver.MasterKey(t)}
	a := h.start(t, testserver.WithEventsStatus(http.StatusServiceUnavailable))
	resp, _ := http.Get(a.AdminURL + "/readyz") //nolint:noctx // A test.
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("readyz with the events service down: %d", resp.StatusCode)
	}
	_ = resp.Body.Close()
	if len(a.Events.Registrations()) != 0 {
		t.Fatal("a registration passed while the service was down")
	}
	a.Events.SetAvailable(true)
	deadline := time.Now().Add(20 * time.Second)
	for len(a.Events.Registrations()) == 0 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if len(a.Events.Registrations()) != 1 {
		t.Fatalf("registrations = %d", len(a.Events.Registrations()))
	}
}

// I10: the events service rejects the registration with a fixed 4xx status.
// Identity is ready. It writes one error log record with the error code, and it
// does not send the registration again. A revoke still writes the event. A 403
// status is a denial. It does not stop the retry (`limithttp.Classify`,
// `platform-go` v0.18.0).
func TestIssue33RegistrationRejectedIntegration(t *testing.T) {
	observability()
	h := &harness{env: testserver.NewEnv(t), ledger: &secretLedger{}, masterKey: testserver.MasterKey(t)}
	f := newFixture(t, h, testserver.WithEventsStatus(http.StatusUnprocessableEntity),
		testserver.WithConfigure(func(c *config.Config) { c.APIToken.MaxPerUser = 5 }))
	events := h.env.NewEventsReader(t)
	deadline := time.Now().Add(10 * time.Second)
	var errs []map[string]any
	for time.Now().Before(deadline) {
		errs = errs[:0]
		for _, rec := range f.a.logs.Records(t) {
			if rec["event"] == "identity.event_types.not_registered" {
				errs = append(errs, rec)
			}
		}
		if len(errs) > 0 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if len(errs) != 1 || errs[0]["level"] != "ERROR" || errs[0]["error_code"] == nil || errs[0]["error_code"] == "" {
		t.Fatalf("log records = %v", errs)
	}
	calls := f.a.Events.Calls()
	time.Sleep(3 * time.Second)
	if got := f.a.Events.Calls(); got != calls || calls != 1 {
		t.Fatalf("calls = %d then %d, want 1 and no retry", calls, got)
	}
	resp, _ := http.Get(f.a.AdminURL + "/readyz") //nolint:noctx // A test.
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("readyz: %d", resp.StatusCode)
	}
	_ = resp.Body.Close()
	admin := f.adminToken(apiAdminScopes)
	id, access := f.apiUser(admin, "i33-rejected", "demo:agent")
	tid, _ := f.mustCreate(access, "t", "demo:ticket:read")
	if resp, _ := f.a.Do(t, http.MethodDelete, "/v1/me/api-tokens/"+tid, access, ""); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("revoke: %d", resp.StatusCode)
	}
	got := f.revokeEventsOf(events, tid)
	if len(got) != 1 {
		t.Fatalf("events = %+v", got)
	}
	checkRevoked(t, got[0], tid, id, "user", id, "user")

	// A 403 status is ErrDenied. The publisher retries with a backoff.
	g := h.start(t, testserver.WithEventsStatus(http.StatusForbidden))
	deadline = time.Now().Add(15 * time.Second)
	for g.Events.Calls() < 2 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if g.Events.Calls() < 2 {
		t.Fatalf("a 403 status gave %d calls, want a retry", g.Events.Calls())
	}
}

// I9: end to end. A service uses the verifier and the revocation listener of
// platform-go v0.18.0. The next verify after the revoke fails within 3 s, before
// the cache time ends.
func TestIssue33EndToEndIntegration(t *testing.T) {
	observability()
	h := &harness{env: testserver.NewEnv(t), ledger: &secretLedger{}, masterKey: testserver.MasterKey(t)}
	f := newFixture(t, h, testserver.WithConfigure(func(c *config.Config) { c.APIToken.MaxPerUser = 5 }))
	admin := f.adminToken(apiAdminScopes)
	_, access := f.apiUser(admin, "i33-e2e", "demo:agent")
	tid, value := f.mustCreate(access, "e2e", "demo:ticket:read")

	v, err := introspect.New(introspect.Config{
		Issuer: f.a.Config.Issuer, IntrospectURL: f.a.PublicURL + "/oauth/introspect", Audience: "demo",
		CacheTTL: time.Minute, InactiveTTL: 0, CacheSize: 100, InactiveCacheSize: 10, MaxConcurrent: 16,
		HTTPTimeout: 5 * time.Second, AllowInsecureHTTP: true, MaxCallsPerSecond: 100,
	}, f.a.TokenSource(t, f.serviceClient))
	if err != nil {
		t.Fatal(err)
	}
	vk := h.env.VK.Admin(t)
	l, err := introspect.NewRevocationListener(v, vk, introspect.RevocationConfig{PollInterval: 200 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	lctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); _ = l.Run(lctx) }()
	t.Cleanup(func() { cancel(); <-done })

	srv := httptest.NewServer(auth.Middleware(auth.ByFormat(nil, v))(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})))
	t.Cleanup(srv.Close)
	call := func() int {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, nil)
		req.Header.Set("Authorization", "Bearer "+value)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	if got := call(); got != http.StatusNoContent {
		t.Fatalf("before the revoke: %d", got)
	}
	if got := call(); got != http.StatusNoContent {
		t.Fatalf("cached call: %d", got)
	}
	if resp, _ := f.a.Do(t, http.MethodDelete, "/v1/me/api-tokens/"+tid, access, ""); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("revoke: %d", resp.StatusCode)
	}
	begin := time.Now()
	for call() != http.StatusUnauthorized {
		if time.Since(begin) > 3*time.Second {
			t.Fatal("the token is still valid 3 s after the revoke")
		}
		time.Sleep(50 * time.Millisecond)
	}
}
