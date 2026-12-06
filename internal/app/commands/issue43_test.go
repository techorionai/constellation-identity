package commands_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/techorionai/constellation-identity/internal/app/commands"
	apperrors "github.com/techorionai/constellation-identity/internal/common/errors"
	"github.com/techorionai/constellation-identity/internal/domain"
	"github.com/techorionai/constellation-identity/internal/ports/manifests"
	"github.com/techorionai/constellation-identity/internal/ports/users"
	"github.com/techorionai/constellation-identity/resources/test/mock"
)

// inviteManifests knows a set of roles. The other methods of the port are not
// used by the command.
type inviteManifests struct {
	manifests.Repository
	roles map[domain.RoleRef]bool
}

func (f *inviteManifests) Role(_ context.Context, ref domain.RoleRef) (domain.Role, error) {
	if f.roles[ref] {
		return domain.Role{Ref: ref}, nil
	}
	return domain.Role{}, manifests.ErrNotFound
}

var supportRole = domain.RoleRef{App: "helpdesk", Role: "support_agent"}

type inviteRig struct {
	env   *env
	audit *mock.Events
	cmd   *commands.InviteUserCommand
}

func newInviteRig(t *testing.T) *inviteRig {
	t.Helper()
	e := newEnv()
	d := e.invites()
	a := &mock.Events{}
	d.Audit = a
	cmd := commands.NewInviteUser(commands.InviteUserDeps{
		InviteDeps: d, UserRoles: e.roles, Manifests: &inviteManifests{roles: map[domain.RoleRef]bool{supportRole: true}},
	})
	return &inviteRig{env: e, audit: a, cmd: cmd}
}

func (r *inviteRig) actions() []string {
	var out []string
	for _, a := range r.audit.Audits {
		out = append(out, a.Action)
	}
	return out
}

func sameActions(got, want []string) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}

// Issue43_U4: a new email with no role makes an invited user and one invite.
func TestIssue43_U4_InviteNewUser(t *testing.T) {
	r := newInviteRig(t)
	res, err := r.cmd.Execute(ctx, commands.InviteUser{Email: " New@Example.com ", Name: "new", Origin: commands.OriginCLI})
	if err != nil {
		t.Fatal(err)
	}
	u, err := r.env.users.GetByEmail(ctx, "new@example.com")
	if err != nil || u.Status != domain.UserInvited || u.ID != res.UserID || !res.New || res.InviteID == "" {
		t.Fatalf("user = %+v, err = %v, res = %+v", u, err, res)
	}
	if len(r.env.tokens.Rows) != 1 || !strings.Contains(res.Link.URL, "/invite?token=") {
		t.Fatalf("tokens = %d, link = %q", len(r.env.tokens.Rows), res.Link.URL)
	}
	if !sameActions(r.actions(), []string{commands.ActionUserCreate, commands.ActionInviteCreate}) {
		t.Fatalf("actions = %v", r.actions())
	}
	for _, a := range r.audit.Audits {
		if a.Details["origin"] != "cli" {
			t.Fatalf("entry %s: details = %v", a.Action, a.Details)
		}
		if strings.Contains(toJSON(a), res.Link.URL) {
			t.Fatalf("the link is in the entry %s", a.Action)
		}
	}
}

// Issue43_U5: a known role is given, and the entry has origin cli.
func TestIssue43_U5_InviteWithRole(t *testing.T) {
	r := newInviteRig(t)
	role := supportRole
	res, err := r.cmd.Execute(ctx, commands.InviteUser{Email: "new@example.com", Name: "new", Role: &role, Origin: commands.OriginCLI})
	if err != nil {
		t.Fatal(err)
	}
	if got := r.env.roles.Rows[res.UserID]; len(got) != 1 || got[0] != supportRole {
		t.Fatalf("roles = %v", got)
	}
	want := []string{commands.ActionUserCreate, commands.ActionInviteCreate, commands.ActionUserRoleAssign}
	if !sameActions(r.actions(), want) {
		t.Fatalf("actions = %v", r.actions())
	}
	last := r.audit.Audits[2]
	if last.Details["origin"] != "cli" || last.Details["role"] != "helpdesk:support_agent" {
		t.Fatalf("details = %v", last.Details)
	}
}

// Issue43_U6: an unknown role gives role_unknown and makes no user.
func TestIssue43_U6_UnknownRole(t *testing.T) {
	r := newInviteRig(t)
	role := domain.RoleRef{App: "helpdesk", Role: "nope"}
	_, err := r.cmd.Execute(ctx, commands.InviteUser{Email: "new@example.com", Name: "new", Role: &role})
	var pe *apperrors.ProblemError
	if !errors.As(err, &pe) || pe.Code != "role_unknown" {
		t.Fatalf("err = %v", err)
	}
	if len(r.env.users.Rows) != 0 || len(r.env.tokens.Rows) != 0 || len(r.audit.Audits) != 0 {
		t.Fatal("the command changed data")
	}
}

// Issue43_U7: an invited user gets a new invite, and the old invite goes.
func TestIssue43_U7_InviteInvitedUser(t *testing.T) {
	r := newInviteRig(t)
	first, err := r.cmd.Execute(ctx, commands.InviteUser{Email: "new@example.com", Name: "new", Origin: commands.OriginCLI})
	if err != nil {
		t.Fatal(err)
	}
	role := supportRole
	second, err := r.cmd.Execute(ctx, commands.InviteUser{Email: "new@example.com", Name: "other name", Role: &role, Origin: commands.OriginCLI})
	if err != nil {
		t.Fatal(err)
	}
	if second.New || second.UserID != first.UserID || second.InviteID == first.InviteID || second.Link.URL == first.Link.URL {
		t.Fatalf("first = %+v, second = %+v", first, second)
	}
	if len(r.env.tokens.Rows) != 1 {
		t.Fatalf("tokens = %d, want 1", len(r.env.tokens.Rows))
	}
	if _, ok := r.env.tokens.Rows[domain.HashSecret(tokenValue(t, first.Link.URL))]; ok {
		t.Fatal("the old invite stays")
	}
	creates := 0
	for _, a := range r.actions() {
		if a == commands.ActionUserCreate {
			creates++
		}
	}
	if creates != 1 {
		t.Fatalf("user create entries = %d, want 1 (%v)", creates, r.actions())
	}
}

func tokenValue(t *testing.T, link string) string {
	t.Helper()
	_, v, ok := strings.Cut(link, "token=")
	if !ok {
		t.Fatalf("link %q has no token", link)
	}
	return v
}

// Issue43_U8: an active user and a disabled user give an error and no change.
func TestIssue43_U8_ActiveAndDisabled(t *testing.T) {
	for status, want := range map[domain.UserStatus]error{domain.UserActive: commands.ErrUserNotInvited, domain.UserDisabled: commands.ErrUserDisabled} {
		r := newInviteRig(t)
		r.env.addUser("u1", "a@example.com", status, "")
		role := supportRole
		_, err := r.cmd.Execute(ctx, commands.InviteUser{Email: "a@example.com", Name: "a", Role: &role, Origin: commands.OriginCLI})
		if !errors.Is(err, want) {
			t.Fatalf("%s: err = %v, want %v", status, err, want)
		}
		if len(r.env.tokens.Rows) != 0 || len(r.audit.Audits) != 0 || len(r.env.roles.Rows["u1"]) != 0 {
			t.Fatalf("%s: the command changed data", status)
		}
	}
}

// Issue43_U9: the API commands with no origin write no origin.
func TestIssue43_U9_NoOriginForAPI(t *testing.T) {
	e := newEnv()
	d := e.invites()
	a := &mock.Events{}
	d.Audit = a
	res, err := commands.NewCreateUser(d).Execute(ctx, commands.CreateUser{Email: "x@example.com", Name: "x"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := commands.NewCreateInvite(d).Execute(ctx, commands.CreateInvite{UserID: res.User.ID}); err != nil {
		t.Fatal(err)
	}
	if len(a.Audits) != 3 {
		t.Fatalf("entries = %d, want 3", len(a.Audits))
	}
	for _, row := range a.Audits {
		if _, ok := row.Details["origin"]; ok {
			t.Fatalf("entry %s has an origin: %v", row.Action, row.Details)
		}
	}
	// With an origin, the entries have it.
	a2 := &mock.Events{}
	d.Audit = a2
	if _, err := commands.NewCreateInvite(d).Execute(ctx, commands.CreateInvite{UserID: res.User.ID, Origin: commands.OriginCLI}); err != nil {
		t.Fatal(err)
	}
	if a2.Audits[0].Details["origin"] != "cli" {
		t.Fatalf("details = %v", a2.Audits[0].Details)
	}
}

// Issue43_U21: the role identity:user gives no row and no entry.
func TestIssue43_U21_ImplicitRole(t *testing.T) {
	r := newInviteRig(t)
	role := domain.UserRole
	res, err := r.cmd.Execute(ctx, commands.InviteUser{Email: "new@example.com", Name: "new", Role: &role, Origin: commands.OriginCLI})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.env.roles.Rows[res.UserID]) != 0 {
		t.Fatalf("roles = %v", r.env.roles.Rows)
	}
	if !sameActions(r.actions(), []string{commands.ActionUserCreate, commands.ActionInviteCreate}) {
		t.Fatalf("actions = %v", r.actions())
	}
}

// hiddenUsers makes GetByEmail blind to the user that another run made at the
// same time. Create still sees the unique email.
type hiddenUsers struct{ *mock.Users }

func (hiddenUsers) GetByEmail(context.Context, string) (domain.User, error) {
	return domain.User{}, users.ErrNotFound
}

// Issue43_U22: a unique violation of the email gives ErrEmailTaken and the
// transaction rolls back.
func TestIssue43_U22_ConcurrentCreate(t *testing.T) {
	e := newEnv()
	e.addUser("u1", "new@example.com", domain.UserInvited, "")
	d := e.invites()
	a := &mock.Events{}
	state := &mock.TxState{}
	d.Audit, d.Tx, d.Users = a, mock.RollbackTx{State: state}, hiddenUsers{e.users}
	cmd := commands.NewInviteUser(commands.InviteUserDeps{InviteDeps: d, UserRoles: e.roles, Manifests: &inviteManifests{}})
	_, err := cmd.Execute(ctx, commands.InviteUser{Email: "new@example.com", Name: "new", Origin: commands.OriginCLI})
	if !errors.Is(err, commands.ErrEmailTaken) {
		t.Fatalf("err = %v", err)
	}
	if state.Rollbacks != 1 || state.Commits != 0 || len(e.tokens.Rows) != 0 || len(a.Audits) != 0 {
		t.Fatalf("state = %+v, tokens = %d, entries = %d", state, len(e.tokens.Rows), len(a.Audits))
	}
}

// Issue43_U1 to U3 and U20: the allow-list of the internal token source.
func TestIssue43_U1_U3_U20_InternalTokenAllowList(t *testing.T) {
	r := newTokenRig(t)
	s := r.source(t, nil)

	// U1: events works as before.
	evTok, err := s.Token(ctx, "events", "events:event_type:register")
	if err != nil {
		t.Fatal(err)
	}
	// U2 and U20: email gets its own token and its own entry.
	mailTok, err := s.Token(ctx, "email", "email:message:send")
	if err != nil {
		t.Fatal(err)
	}
	_, claims := payloadOf(t, mailTok)
	if claims["aud"] != "email" || claims["scope"] != "email:message:send" || claims["app"] != "identity" || claims["client_id"] != "identity" {
		t.Fatalf("claims = %v", claims)
	}
	if mailTok == evTok || len(r.audit.Audits) != 2 {
		t.Fatalf("entries = %d", len(r.audit.Audits))
	}
	a := r.audit.Audits[1]
	if a.Action != commands.ActionTokenIssue || a.Details["audience"] != "email" || a.Details["grant"] != "internal" {
		t.Fatalf("entry = %+v", a)
	}
	if scopes, _ := a.Details["scopes"].([]string); len(scopes) != 1 || scopes[0] != "email:message:send" {
		t.Fatalf("scopes = %v", a.Details["scopes"])
	}
	// A third request for events returns the kept token with no new entry.
	again, err := s.Token(ctx, "events", "events:event_type:register")
	if err != nil || again != evTok || len(r.audit.Audits) != 2 {
		t.Fatalf("events again: same = %v, err = %v, entries = %d", again == evTok, err, len(r.audit.Audits))
	}
	mailAgain, err := s.Token(ctx, "email", "email:message:send")
	if err != nil || mailAgain != mailTok || len(r.audit.Audits) != 2 {
		t.Fatalf("email again: same = %v, err = %v, entries = %d", mailAgain == mailTok, err, len(r.audit.Audits))
	}

	// U3: other pairs are refused and write no entry.
	for name, call := range map[string]func() (string, error){
		"email read":     func() (string, error) { return s.Token(ctx, "email", "email:message:read") },
		"events on mail": func() (string, error) { return s.Token(ctx, "email", "events:event_type:register") },
		"mail on events": func() (string, error) { return s.Token(ctx, "events", "email:message:send") },
		"unknown":        func() (string, error) { return s.Token(ctx, "audit", "audit:entry:read") },
		"two scopes":     func() (string, error) { return s.Token(ctx, "email", "email:message:send", "email:message:read") },
	} {
		got, err := call()
		if !errors.Is(err, commands.ErrInternalTokenRefused) || got != "" {
			t.Errorf("%s: token %q, err %v", name, got, err)
		}
	}
	if len(r.audit.Audits) != 2 {
		t.Fatalf("a refused call wrote an entry: %d", len(r.audit.Audits))
	}
}
