//go:build integration

package services_test

import (
	"html"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/techorionai/constellation-identity/internal/adapters/postgres"
	"github.com/techorionai/constellation-identity/internal/domain"
	"github.com/techorionai/constellation-identity/resources/test/testserver"
	swa "github.com/techorionai/constellation-identity/resources/test/webauthn"
)

func clientName(t *testing.T, f *fixture, id string) string {
	t.Helper()
	var name string
	if err := f.a.Pool(t).QueryRow(ctx, `SELECT name FROM clients WHERE id = $1`, id).Scan(&name); err != nil {
		t.Fatal(err)
	}
	return name
}

func linkTo(f *fixture, id, url string) string {
	return `<a href="` + url + `">` + html.EscapeString(clientName(f.t, f, id)) + `</a>`
}

// I1, I2, I7: the app links of the "what next" page.
func TestIssue49_AppLinksIntegration(t *testing.T) {
	observability()
	h := &harness{env: testserver.NewEnv(t), ledger: &secretLedger{}, masterKey: testserver.MasterKey(t)}
	f := newFixture(t, h)
	pool := f.a.Pool(t)
	if _, err := pool.Exec(ctx, `UPDATE clients SET disabled = true WHERE id = 'loopback-ui'`); err != nil {
		t.Fatal(err)
	}

	// I1: only the enabled public clients return, with their URIs. The service
	// clients do not return.
	links, err := postgres.NewClients(pool).PublicClientLinks(ctx)
	if err != nil {
		t.Fatal(err)
	}
	byApp := map[string]domain.ClientLink{}
	for _, l := range links {
		byApp[l.App+"|"+strings.Join(l.PostLogoutRedirectURIs, ",")] = l
	}
	if len(links) != 2 {
		t.Fatalf("links = %+v, want demo-ui and admin-ui", links)
	}
	demo, ok := byApp["demo|"+demoPostLogout]
	if !ok || len(demo.LoginRedirectURIs) != 1 || demo.LoginRedirectURIs[0] != demoRedirect {
		t.Fatalf("demo link = %+v", demo)
	}
	adm, ok := byApp["identity|"]
	if !ok || len(adm.LoginRedirectURIs) != 1 || adm.LoginRedirectURIs[0] != adminRedirect {
		t.Fatalf("admin link = %+v", adm)
	}

	// I2: the page of a logged in user has the links. A client with no
	// post-logout URI gets the origin of its login URI. A disabled client does not show.
	body := f.page(f.admin, "/login/done")
	for _, want := range []string{linkTo(f, "demo-ui", demoPostLogout), linkTo(f, "admin-ui", "https://admin.example.com")} {
		if !strings.Contains(body, want) {
			t.Errorf("the page has no %s:\n%s", want, body)
		}
	}
	if strings.Contains(body, "localhost:3000") || strings.Contains(body, "No app is registered") {
		t.Errorf("the page shows a disabled client or no app text:\n%s", body)
	}

	// I7: a user with no role and no second factor logs in directly.
	f.newUser(f.adminToken(adminScopes), "i49-user@example.com", userPassword)
	web := f.a.NewWeb()
	f.passwordLogin(web, "i49-user@example.com", userPassword, "/login/done")
	body = f.page(web, "/login/done")
	if !strings.Contains(body, linkTo(f, "demo-ui", demoPostLogout)) || !strings.Contains(body, "Add TOTP or a passkey to protect your account.") {
		t.Errorf("the page of a user:\n%s", body)
	}
}

// I4, I5, I6: the "what next" page with the rule "MFA for admins".
func TestIssue49_AdminIntegration(t *testing.T) {
	observability()
	h := &harness{env: testserver.NewEnv(t), ledger: &secretLedger{}, masterKey: testserver.MasterKey(t)}
	g := newFixture(t, h, mfaOptions(requireAdmins())...)

	// I4: the setup of the first admin goes to the TOTP page as before. The
	// recovery codes page has the link "Continue".
	resp, setupPage := g.admin.Get(t, "/account/totp?required=1")
	status(t, resp, http.StatusOK, "GET /account/totp")
	secret := testserver.SetupSecretOf(t, setupPage)
	resp, body := g.admin.PostForm(t, "/account/totp", urlValues("code", testserver.TOTPCode(t, secret, g.clock.Now())))
	status(t, resp, http.StatusOK, "POST /account/totp")
	if !strings.Contains(string(body), `<a href="/login/done">Continue</a>`) {
		t.Fatalf("the recovery codes page has no Continue link:\n%s", body)
	}
	g.a.ledger.add(&g.a.ledger.flow, secret)
	for _, c := range testserver.RecoveryCodesOf(t, body) {
		g.a.ledger.add(&g.a.ledger.flow, c)
		g.a.ledger.add(&g.a.ledger.flow, strings.ReplaceAll(c, "-", ""))
	}
	page := g.page(g.admin, "/login/done")
	if !strings.Contains(page, "TOTP is on.") || strings.Contains(page, "must have TOTP") {
		t.Fatalf("the page after the setup:\n%s", page)
	}
	admin := &mfaUser{id: g.userID("admin@example.com"), email: "admin@example.com", web: g.admin, secret: secret, password: adminPassword}
	tok := g.adminMFAToken(admin, adminMFAScopes)

	// I5: an admin with a password session only sees the notice.
	g.newUser(tok, "i49-admin@example.com", userPassword, "identity:admin")
	web := g.a.NewWeb()
	g.passwordLogin(web, "i49-admin@example.com", userPassword, "/account/totp?required=1")
	page = g.page(web, "/login/done")
	for _, want := range []string{"Your account must have TOTP or a passkey.", `<a href="/account/totp?required=1">Set up TOTP</a>`, `<a href="/account/passkeys">Add a passkey</a>`} {
		if !strings.Contains(page, want) {
			t.Errorf("the page of an admin with no factor has no %q:\n%s", want, page)
		}
	}

	// I6: a passkey in place of TOTP. The passkeys page has the link "Continue".
	if page = g.page(web, "/account/passkeys?required=1"); strings.Contains(page, `<a href="/login/done">Continue</a>`) {
		t.Fatalf("the passkeys page of a user with no passkey has a Continue link:\n%s", page)
	}
	key := g.newAuthenticator(swa.ES256)
	resp2, m := g.registerPasskey(web, key, "Admin key")
	status(t, resp2, http.StatusOK, "register a passkey")
	if m["redirect"] != "/account/passkeys" {
		t.Fatalf("finish = %v", m)
	}
	g.a.trackSession(web)
	if page = g.page(web, "/account/passkeys"); !strings.Contains(page, `<a href="/login/done">Continue</a>`) {
		t.Fatalf("the passkeys page has no Continue link:\n%s", page)
	}
	page = g.page(web, "/login/done")
	if !strings.Contains(page, "Passkeys: 1.") || strings.Contains(page, "must have TOTP") {
		t.Fatalf("the page after a passkey:\n%s", page)
	}
}

func urlValues(kv ...string) url.Values {
	v := url.Values{}
	for i := 0; i+1 < len(kv); i += 2 {
		v.Set(kv[i], kv[i+1])
	}
	return v
}
