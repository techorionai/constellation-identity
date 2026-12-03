//go:build integration

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/techorionai/constellation-identity/resources/test/testserver"
)

const (
	rolesAdminEmail    = "admin@example.com"
	rolesAdminPassword = "a long admin password"
	rolesRedirect      = "https://testapp.example.com/cb"
)

// rolesEnv has a server with the first admin, a service client for the app
// testapp, and a public client for testapp. The subcommands use the same
// database.
type rolesEnv struct {
	srv    *testserver.Server
	client testserver.ServiceClient
}

func newRolesEnv(t *testing.T) *rolesEnv {
	t.Helper()
	env := testserver.NewEnv(t)
	db := env.NewDB(t)
	setEnv(t, env, db)
	var out, errOut bytes.Buffer
	if code := run([]string{"setup-link"}, &out, &errOut); code != 0 {
		t.Fatalf("setup-link: exit code = %d, stderr = %s", code, errOut.String())
	}
	client := testserver.NewServiceClient(t, "testapp", "testapp")
	publics := []testserver.PublicClient{{ID: "testapp-ui", App: "testapp", RedirectURIs: []string{rolesRedirect}}}
	srv := env.Start(t, testserver.WithDB(db), testserver.WithPublicClients(t, publics, client))
	resp, _ := srv.NewWeb().PostForm(t, "/setup", url.Values{
		"token": {testserver.TokenOf(t, strings.TrimSpace(out.String()))}, "email": {rolesAdminEmail}, "name": {"Admin"},
		"password": {rolesAdminPassword}, "password2": {rolesAdminPassword},
	})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("setup: status = %d", resp.StatusCode)
	}
	e := &rolesEnv{srv: srv, client: client}
	e.publish(t, []string{"agent", "admin"})
	return e
}

// publish publishes a new manifest version of testapp with the roles.
func (e *rolesEnv) publish(t *testing.T, roles []string) {
	t.Helper()
	type perm struct {
		Key         string `json:"key"`
		Description string `json:"description"`
	}
	type role struct {
		Key         string   `json:"key"`
		Name        string   `json:"name"`
		Description string   `json:"description"`
		Permissions []string `json:"permissions"`
	}
	m := struct {
		App          string `json:"app"`
		Permissions  []perm `json:"permissions"`
		DefaultRoles []role `json:"defaultRoles"`
	}{App: "testapp", Permissions: []perm{{Key: "testapp:thing:read", Description: "Read things"}}}
	for _, k := range roles {
		m.DefaultRoles = append(m.DefaultRoles, role{Key: k, Name: k, Description: "Role " + k, Permissions: []string{"testapp:thing:read"}})
	}
	body, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := e.srv.TokenSource(t, e.client).Token(context.Background(), "identity", "identity:manifest:publish")
	if err != nil {
		t.Fatal(err)
	}
	resp, b := e.srv.Do(t, http.MethodPut, "/v1/permission-manifests/testapp", tok, string(body))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("publish: status = %d, body = %s", resp.StatusCode, b)
	}
}

// cli runs a subcommand and returns the exit code, stdout, and stderr.
func cli(args ...string) (int, string, string) {
	var out, errOut bytes.Buffer
	code := run(args, &out, &errOut)
	return code, strings.TrimSpace(out.String()), strings.TrimSpace(errOut.String())
}

type outboxEntry struct {
	Actor     string `json:"actor"`
	ActorType string `json:"actortype"`
	Data      struct {
		Target  *struct{ ID string } `json:"target"`
		Details map[string]any       `json:"details"`
	} `json:"data"`
}

// outbox returns the entries of the audit outbox with the action.
func (e *rolesEnv) outbox(t *testing.T, action string) []outboxEntry {
	t.Helper()
	rows, err := e.srv.Pool(t).Query(context.Background(),
		`SELECT payload FROM platform_audit_outbox WHERE payload->'data'->>'action' = $1 ORDER BY id`, action)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []outboxEntry
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			t.Fatal(err)
		}
		var en outboxEntry
		if err := json.Unmarshal(raw, &en); err != nil {
			t.Fatal(err)
		}
		out = append(out, en)
	}
	return out
}

func (e *rolesEnv) count(t *testing.T, query string, args ...any) int {
	t.Helper()
	var n int
	if err := e.srv.Pool(t).QueryRow(context.Background(), query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

const roleRows = `SELECT count(*) FROM user_roles ur JOIN users u ON u.id = ur.user_id WHERE u.email = $1 AND ur.app = $2 AND ur.role = $3`

// I1 to I9, I12, I13, I15, I16: the role subcommands. I11 is covered by U6 and by the
// admin API tests of issue 25, which check the entry of UserRoles_assign.
func TestIssue37_RoleSubcommands(t *testing.T) {
	e := newRolesEnv(t)

	// I1: assign with an email in other letter case.
	code, out, errOut := cli("assign-role", "ADMIN@Example.COM", "testapp:agent")
	if code != 0 || out != "assigned" {
		t.Fatalf("I1: exit = %d, stdout = %q, stderr = %q", code, out, errOut)
	}
	if n := e.count(t, roleRows+` AND ur.source = 'api'`, rolesAdminEmail, "testapp", "agent"); n != 1 {
		t.Fatalf("I1: rows = %d", n)
	}
	entries := e.outbox(t, "identity:user_role:assign")
	var cliEntries []outboxEntry
	for _, en := range entries {
		if en.Data.Details["origin"] == "cli" {
			cliEntries = append(cliEntries, en)
		}
	}
	if len(cliEntries) != 1 {
		t.Fatalf("I1: entries = %+v", entries)
	}
	en := cliEntries[0]
	if en.Actor != "identity" || en.ActorType != "service" || en.Data.Target == nil || en.Data.Details["role"] != "testapp:agent" {
		t.Fatalf("I1: entry = %+v", en)
	}

	// I2: a second assign adds no entry.
	code, out, errOut = cli("assign-role", rolesAdminEmail, "testapp:agent")
	if code != 0 || out != "already assigned" || len(e.outbox(t, "identity:user_role:assign")) != len(entries) {
		t.Fatalf("I2: exit = %d, stdout = %q, stderr = %q", code, out, errOut)
	}

	// I5: after a new login, the token has the scope of the role.
	web := e.srv.NewWeb()
	p := testserver.NewPKCE(t)
	loc := web.CodeFlow(t, testserver.AuthorizeQuery("testapp-ui", rolesRedirect, "openid testapp:thing:read", p, nil), rolesAdminEmail, rolesAdminPassword)
	resp, tr := e.srv.TokenRequest(t, testserver.CodeForm("testapp-ui", loc.Query().Get("code"), rolesRedirect, p.Verifier))
	if resp.StatusCode != http.StatusOK || !slices.Contains(strings.Fields(tr.Scope), "testapp:thing:read") {
		t.Fatalf("I5: status = %d, scope = %q, error = %q", resp.StatusCode, tr.Scope, tr.Error)
	}

	// I6: list the roles.
	code, out, errOut = cli("list-roles", rolesAdminEmail)
	want := "identity:admin api\nidentity:user config\ntestapp:agent api"
	if code != 0 || out != want {
		t.Fatalf("I6: exit = %d, stdout = %q, stderr = %q", code, out, errOut)
	}

	// I12: a new manifest version without the role makes it pending.
	e.publish(t, []string{"admin"})
	code, out, _ = cli("list-roles", rolesAdminEmail)
	if code != 0 || !strings.Contains(out, "testapp:agent api pending") {
		t.Fatalf("I12: exit = %d, stdout = %q", code, out)
	}
	e.publish(t, []string{"agent", "admin"})

	// I3 and I13: roles that no published manifest has.
	for _, ref := range []string{"nomanifest:agent", "testapp:missing"} {
		before := len(e.outbox(t, "identity:user_role:assign"))
		code, _, errOut = cli("assign-role", rolesAdminEmail, ref)
		if code != 1 || !strings.Contains(errOut, "the role is not in a published manifest. Start the service of the app first, then try again.") {
			t.Fatalf("I3/I13 %s: exit = %d, stderr = %q", ref, code, errOut)
		}
		app, role, _ := strings.Cut(ref, ":")
		if n := e.count(t, roleRows, rolesAdminEmail, app, role); n != 0 || len(e.outbox(t, "identity:user_role:assign")) != before {
			t.Fatalf("I3/I13 %s: rows = %d", ref, n)
		}
	}

	// I4: unknown and invalid emails.
	for _, mail := range []string{"nobody@example.com", "not an email"} {
		code, _, errOut = cli("assign-role", mail, "testapp:agent")
		if code != 1 || !strings.Contains(errOut, "no user has this email") {
			t.Fatalf("I4 %q: exit = %d, stderr = %q", mail, code, errOut)
		}
	}

	// I15 and I16: the implicit role.
	before := len(e.outbox(t, "identity:user_role:assign"))
	code, out, _ = cli("assign-role", rolesAdminEmail, "identity:user")
	if code != 0 || out != "already assigned" || len(e.outbox(t, "identity:user_role:assign")) != before ||
		e.count(t, roleRows, rolesAdminEmail, "identity", "user") != 0 {
		t.Fatalf("I15: exit = %d, stdout = %q", code, out)
	}
	code, _, errOut = cli("revoke-role", rolesAdminEmail, "identity:user")
	if code != 1 || !strings.Contains(errOut, "the role identity:user is implicit and cannot be removed") || len(e.outbox(t, "identity:user_role:remove")) != 0 {
		t.Fatalf("I16: exit = %d, stderr = %q", code, errOut)
	}

	// I8: the last active admin keeps identity:admin.
	code, _, errOut = cli("revoke-role", rolesAdminEmail, "identity:admin")
	if code != 1 || !strings.Contains(errOut, "the user is the last active admin") ||
		e.count(t, roleRows, rolesAdminEmail, "identity", "admin") != 1 {
		t.Fatalf("I8: exit = %d, stderr = %q", code, errOut)
	}

	// I7: revoke.
	code, out, errOut = cli("revoke-role", rolesAdminEmail, "testapp:agent")
	if code != 0 || out != "revoked" {
		t.Fatalf("I7: exit = %d, stdout = %q, stderr = %q", code, out, errOut)
	}
	removed := e.outbox(t, "identity:user_role:remove")
	if len(removed) != 1 || removed[0].Data.Details["origin"] != "cli" {
		t.Fatalf("I7: entries = %+v", removed)
	}

	// I9: a role that the user does not hold.
	code, _, errOut = cli("revoke-role", rolesAdminEmail, "testapp:agent")
	if code != 1 || !strings.Contains(errOut, "the user does not have the role") {
		t.Fatalf("I9: exit = %d, stderr = %q", code, errOut)
	}
}

// I10 and I14: the user status note.
func TestIssue37_UserStatusNote(t *testing.T) {
	for _, status := range []string{"disabled", "invited"} {
		e := newRolesEnv(t)
		if _, err := e.srv.Pool(t).Exec(context.Background(), `UPDATE users SET status = $1`, status); err != nil {
			t.Fatal(err)
		}
		code, out, errOut := cli("assign-role", rolesAdminEmail, "testapp:agent")
		if code != 0 || out != "assigned" || !strings.Contains(errOut, "note: the user status is "+status) {
			t.Fatalf("I10/I14 %s: exit = %d, stdout = %q, stderr = %q", status, code, out, errOut)
		}
	}
}
