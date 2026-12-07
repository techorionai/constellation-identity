package pages_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/techorionai/constellation-platform-go/executor"

	adaptertotp "github.com/techorionai/constellation-identity/internal/adapters/totp"
	"github.com/techorionai/constellation-identity/internal/app/commands"
	"github.com/techorionai/constellation-identity/internal/app/queries"
	"github.com/techorionai/constellation-identity/internal/domain"
	"github.com/techorionai/constellation-identity/internal/handlers/http/pages"
	"github.com/techorionai/constellation-identity/resources/test/mock"
	"github.com/techorionai/constellation-identity/resources/test/testserver"
)

// doneEnv sets up a handler for the "what next" page and the pages of the setup.
type doneEnv struct {
	// noMFA leaves Deps.MFA nil.
	noMFA bool
	// noUser leaves the user out of the user repository, so MFA.Status fails.
	noUser bool
	// admin gives the user the admin role and turns on the rule for admins.
	admin bool
	// totp turns on TOTP for the user.
	totp bool
	// recoveryOnly gives the user unused recovery codes and no other factor.
	recoveryOnly bool
	// passkeys is the number of stored passkeys of the user.
	passkeys int
	// passkeysOn turns on the passkeys.
	passkeysOn bool
	// apps and appsErr are the answer of the app links query.
	apps    []queries.AppLink
	appsErr error
	// log receives the log of the handler.
	log *bytes.Buffer
}

func (e doneEnv) handler(t *testing.T) http.Handler {
	t.Helper()
	if e.log == nil {
		e.log = &bytes.Buffer{}
	}
	deps := pages.Deps{
		Issuer: "http://localhost:8080", PasskeysOn: e.passkeysOn, Log: slog.New(slog.NewTextHandler(e.log, nil)),
		AppLinks: executor.FuncWithReturn[queries.AppLinks, []queries.AppLink](func(context.Context, queries.AppLinks) ([]queries.AppLink, error) {
			return e.apps, e.appsErr
		}),
		Session: executor.FuncWithReturn[queries.SessionFromCookie, queries.SessionResult](func(_ context.Context, q queries.SessionFromCookie) (queries.SessionResult, error) {
			if q.Token == "" {
				return queries.SessionResult{}, queries.ErrNoSession
			}
			return queries.SessionResult{
				Session: domain.Session{ID: "s1", UserID: testUser, AuthTime: time.Now(), AuthMethods: []string{domain.AMRMFA}},
				User:    domain.User{ID: testUser, Email: "a@example.com", Name: "A"},
			}, nil
		}),
		Touch: executor.Func[commands.TouchSession](func(context.Context, commands.TouchSession) error { return nil }),
	}
	if !e.noMFA {
		keys := mock.NewPasskeys()
		for i := range e.passkeys {
			id := "00000000-0000-4000-8000-0000000000e" + string(rune('1'+i))
			keys.Add(domain.PasskeyCredential{
				Passkey: domain.Passkey{ID: id, UserID: testUser, Name: "key", CreatedAt: time.Now()}, CredentialID: []byte{byte(i + 1)},
			})
		}
		repo := mock.NewMFA()
		repo.Passkeys = keys
		if e.totp {
			repo.TOTP[testUser] = domain.TOTPRecord{UserID: testUser, CreatedAt: time.Now()}
		}
		if e.recoveryOnly {
			repo.Codes[testUser] = map[string]*time.Time{"hash-1": nil}
		}
		sessions := mock.NewSessions()
		sessions.Rows["s1"] = domain.Session{ID: "s1", UserID: testUser, AuthTime: time.Now()}
		users := mock.NewUsers()
		if !e.noUser {
			users.Rows[testUser] = domain.User{ID: testUser, Email: "a@example.com", Name: "A", Status: domain.UserActive}
		}
		roles := mock.NewUserRoles(users)
		if e.admin {
			roles.Perms[domain.AdminRole] = []string{domain.AdminPermission}
			if _, err := roles.Assign(context.Background(), testUser, domain.AdminRole, domain.AssignmentAPI); err != nil {
				t.Fatal(err)
			}
		}
		cmd, err := commands.NewMFA(commands.MFADeps{
			TokenEvents: &mock.TokenEvents{}, Users: users, UserRoles: roles, Sessions: sessions, MFA: repo,
			TOTP: adaptertotp.New(), Sealer: mock.Sealer{}, Issuer: "Constellation", Passkeys: keys, WebAuthn: &mock.WebAuthn{},
			Ceremonies: mock.NewCeremonies(), PasskeysOn: e.passkeysOn, Pending: mock.NewPending(), Setups: mock.NewSetups(),
			Failures: mock.NewFailures(), Events: &mock.Events{}, Audit: &mock.Events{}, Tx: mock.Tx{}, MaxFailures: 10,
			FailureWindow: time.Minute, RequireMFAForAdmins: e.admin, Log: slog.New(slog.NewTextHandler(discardWriter{}, nil)),
		})
		if err != nil {
			t.Fatal(err)
		}
		deps.MFA = cmd
	}
	h, err := pages.New(deps)
	if err != nil {
		t.Fatal(err)
	}
	return h.Routes()
}

func sessionCookie() *http.Cookie {
	return &http.Cookie{Name: pages.CookieName, Value: "session"} //nolint:gosec // G124: a request cookie has no attributes.
}

func (e doneEnv) get(t *testing.T, path string) (*httptest.ResponseRecorder, string) {
	t.Helper()
	req := newRequest(http.MethodGet, path, nil)
	req.AddCookie(sessionCookie())
	rec := httptest.NewRecorder()
	e.handler(t).ServeHTTP(rec, req)
	return rec, rec.Body.String()
}

func mustContain(t *testing.T, body string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(body, w) {
			t.Errorf("the page has no %q:\n%s", w, body)
		}
	}
}

func mustNotContain(t *testing.T, body string, bad ...string) {
	t.Helper()
	for _, w := range bad {
		if strings.Contains(body, w) {
			t.Errorf("the page has %q:\n%s", w, body)
		}
	}
}

// U7: the page has one h1, the sentence, and the app links.
func TestIssue49_U7_Apps(t *testing.T) {
	env := doneEnv{apps: []queries.AppLink{{Name: "helpdesk UI", URL: "http://localhost:8081/"}, {Name: "Other", URL: "https://other.example.com/"}}}
	rec, body := env.get(t, "/login/done")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	if strings.Count(body, "<h1>") != 1 {
		t.Errorf("h1 count != 1")
	}
	mustContain(t, body, "<title>You are logged in</title>", "<h1>You are logged in</h1>", "You are logged in as A.", "<h2>Open an app</h2>",
		`<a href="http://localhost:8081/">helpdesk UI</a>`, `<a href="https://other.example.com/">Other</a>`,
		`<a href="/account/security">Account security</a>`)
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("Cache-Control = %q", rec.Header().Get("Cache-Control"))
	}
}

// U8: no app link.
func TestIssue49_U8_NoApps(t *testing.T) {
	_, body := doneEnv{}.get(t, "/login/done")
	mustContain(t, body, "No app is registered. Ask your admin to add an app client.")
}

// U9: a failure of the app links query does not fail the page.
func TestIssue49_U9_AppsError(t *testing.T) {
	logs := &bytes.Buffer{}
	rec, body := doneEnv{appsErr: errors.New("db down"), log: logs}.get(t, "/login/done")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	mustContain(t, body, "The app list is not available.")
	mustNotContain(t, body, "No app is registered", "db down")
	if !strings.Contains(logs.String(), "db down") {
		t.Errorf("the log has no error: %s", logs)
	}
}

// U10: an admin with no second factor sees the notice and the two links.
func TestIssue49_U10_RequiredNoFactor(t *testing.T) {
	_, body := doneEnv{admin: true, passkeysOn: true}.get(t, "/login/done")
	mustContain(t, body, "Your account must have TOTP or a passkey.", `<a href="/account/totp?required=1">Set up TOTP</a>`,
		`<a href="/account/passkeys">Add a passkey</a>`)
	mustNotContain(t, body, "Add TOTP or a passkey to protect your account.")
}

// U11: a user with no rule and no second factor, passkeys off.
func TestIssue49_U11_NoFactorNoRule(t *testing.T) {
	_, body := doneEnv{}.get(t, "/login/done")
	mustContain(t, body, "Add TOTP or a passkey to protect your account.")
	mustNotContain(t, body, "Add a passkey</a>", "must have TOTP")
}

// U12: the name is escaped and an unsafe URL is filtered.
func TestIssue49_U12_Escape(t *testing.T) {
	env := doneEnv{apps: []queries.AppLink{{Name: "<script>x</script>", URL: "javascript:alert(1)"}}}
	rec, body := env.get(t, "/login/done")
	mustContain(t, body, "&lt;script&gt;x&lt;/script&gt;", `href="#ZgotmplZ"`)
	mustNotContain(t, body, "<script>x", "javascript:")
	want := "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
	if got := rec.Header().Get("Content-Security-Policy"); got != want {
		t.Errorf("CSP = %q", got)
	}
}

// U19: no MFA in the deps. The page shows only the link.
func TestIssue49_U19_NoMFA(t *testing.T) {
	rec, body := doneEnv{noMFA: true}.get(t, "/login/done")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	mustContain(t, body, `<a href="/account/security">Account security</a>`)
	mustNotContain(t, body, "TOTP is on", "Add TOTP or a passkey", "must have TOTP", "not available")
}

// U20: the status of the second factor fails. The page still works.
func TestIssue49_U20_StatusError(t *testing.T) {
	logs := &bytes.Buffer{}
	rec, body := doneEnv{noUser: true, log: logs}.get(t, "/login/done")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	mustContain(t, body, "The state of your second factor is not available.", `<a href="/account/security">Account security</a>`)
	if !strings.Contains(logs.String(), "level=WARN") {
		t.Errorf("the log has no warning: %s", logs)
	}
}

// U21: TOTP and two stored passkeys, passkeys off and on.
func TestIssue49_U21_Factors(t *testing.T) {
	_, off := doneEnv{totp: true, passkeys: 2}.get(t, "/login/done")
	mustContain(t, off, "TOTP is on.")
	mustNotContain(t, off, "Passkeys:")
	_, on := doneEnv{totp: true, passkeys: 2, passkeysOn: true}.get(t, "/login/done")
	mustContain(t, on, "TOTP is on.", "Passkeys: 2.")
	if strings.Index(on, "TOTP is on.") > strings.Index(on, "Passkeys: 2.") {
		t.Errorf("TOTP must come first:\n%s", on)
	}
	_, only := doneEnv{passkeys: 1, passkeysOn: true}.get(t, "/login/done")
	mustContain(t, only, "Passkeys: 1.")
	mustNotContain(t, only, "TOTP is on.", "Add TOTP or a passkey")
}

// U13: the recovery codes page of the setup has the link "Continue". With a
// return_to the link goes to the return_to.
func TestIssue49_U13_RecoveryContinue(t *testing.T) {
	for _, tc := range []struct{ query, want string }{
		{"", `<a href="/login/done">Continue</a>`},
		{"?return_to=%2Faccount%2Fsecurity", `<a href="/account/security">Continue</a>`},
	} {
		env := doneEnv{}
		routes := env.handler(t)
		do := func(req *http.Request) (*httptest.ResponseRecorder, string) {
			req.AddCookie(sessionCookie())
			rec := httptest.NewRecorder()
			routes.ServeHTTP(rec, req)
			return rec, rec.Body.String()
		}
		_, page := do(newRequest(http.MethodGet, "/account/totp"+tc.query, nil))
		secret := testserver.SetupSecretOf(t, []byte(page))
		form := url.Values{"code": {testserver.TOTPCode(t, secret, time.Now())}}
		if tc.query != "" {
			form.Set("return_to", "/account/security")
		}
		req := newRequest(http.MethodPost, "/account/totp", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec, body := do(req)
		if rec.Code != http.StatusOK {
			t.Fatalf("POST /account/totp: %d %s", rec.Code, body)
		}
		mustContain(t, body, "Recovery codes", tc.want)
	}
}

// U14: the passkeys page has the link "Continue" for a user with a passkey and
// no auth request only.
func TestIssue49_U14_PasskeysContinue(t *testing.T) {
	link := `<a href="/login/done">Continue</a>`
	_, one := doneEnv{passkeys: 1, passkeysOn: true}.get(t, "/account/passkeys")
	mustContain(t, one, link)
	_, none := doneEnv{passkeysOn: true}.get(t, "/account/passkeys")
	mustNotContain(t, none, link)
	_, withAuth := doneEnv{passkeys: 1, passkeysOn: true}.get(t, "/account/passkeys?authRequest=ar-1")
	mustNotContain(t, withAuth, link)
	_, withReturn := doneEnv{passkeys: 1, passkeysOn: true}.get(t, "/account/passkeys?return_to=%2Faccount%2Fsecurity")
	mustNotContain(t, withReturn, link)
}

// U14 (regeneration): the page of new recovery codes after a regeneration has
// no link "Continue" to the "what next" page.
func TestIssue49_U14_RegenerationNoContinue(t *testing.T) {
	routes := doneEnv{totp: true}.handler(t)
	req := newRequest(http.MethodPost, "/account/recovery-codes", nil)
	req.AddCookie(sessionCookie())
	rec := httptest.NewRecorder()
	routes.ServeHTTP(rec, req)
	body := rec.Body.String()
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /account/recovery-codes: %d %s", rec.Code, body)
	}
	mustContain(t, body, "Recovery codes")
	mustNotContain(t, body, `href="/login/done"`, ">Continue<")
}

// R2: a user with only unused recovery codes sees the text to add a second
// factor, not an empty section.
func TestIssue49_R2_RecoveryCodesOnly(t *testing.T) {
	_, body := doneEnv{recoveryOnly: true}.get(t, "/login/done")
	mustContain(t, body, "Add TOTP or a passkey to protect your account.")
}

// U15: the style sheet has the rules of the notice and of the link list.
func TestIssue49_U15_Styles(t *testing.T) {
	css, err := os.ReadFile("assets/pages.css")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{".notice {", ".links {"} {
		if !strings.Contains(string(css), want) {
			t.Errorf("pages.css has no %q", want)
		}
	}
}

// U16: the docs say that an admin needs TOTP or a passkey.
func TestIssue49_U16_Docs(t *testing.T) {
	for _, f := range []string{"first-start.md", "configuration.md"} {
		b, err := os.ReadFile("../../../../docs/" + f) //nolint:gosec // G304: a fixed list of doc names.
		if err != nil {
			t.Fatal(err)
		}
		s := string(b)
		if !strings.Contains(s, "TOTP or a passkey") {
			t.Errorf("%s has no \"TOTP or a passkey\"", f)
		}
		for _, bad := range []string{"Without TOTP,", "with no TOTP gets"} {
			if strings.Contains(s, bad) {
				t.Errorf("%s has %q", f, bad)
			}
		}
	}
}
