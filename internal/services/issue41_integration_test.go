//go:build integration

package services_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/techorionai/constellation-identity/resources/test/testserver"
)

// TestIssue41Integration covers I1, I2, and I3 of issue 41. The requests go
// through the full handler chain of the test server.
func TestIssue41Integration(t *testing.T) {
	observability()
	h := &harness{env: testserver.NewEnv(t), ledger: &secretLedger{}, masterKey: testserver.MasterKey(t)}
	f := newFixture(t, h)
	a := f.a
	web := a.NewWeb()

	// I1 and I2: the icon routes reach the pages router.
	for _, path := range []string{"/favicon.ico", "/assets/favicon.svg"} {
		resp, body := web.Get(t, path)
		status(t, resp, http.StatusOK, path)
		if resp.Header.Get("Content-Type") != "image/svg+xml" || resp.Header.Get("Cache-Control") != "public, max-age=86400" {
			t.Fatalf("%s: headers = %v", path, resp.Header)
		}
		if !strings.HasPrefix(string(body), "<svg") {
			t.Fatalf("%s: body = %s", path, body)
		}
		if !strings.Contains(resp.Header.Get("Content-Security-Policy"), "img-src 'self'") {
			t.Fatalf("%s: no CSP", path)
		}
	}

	// I3: the login page has img-src and the icon link.
	resp, body := web.Get(t, "/login")
	status(t, resp, http.StatusOK, "login")
	assertPageHeaders(t, resp)
	if csp := resp.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "img-src 'self'; form-action 'self'") {
		t.Fatalf("CSP = %q", csp)
	}
	if !strings.Contains(string(body), `<link rel="icon" href="/assets/favicon.svg" type="image/svg+xml">`) {
		t.Fatalf("login body has no icon link: %s", body)
	}

	// I3: the login page of an authorization request has the origin of the
	// client in form-action, after img-src, and the icon link.
	p := testserver.NewPKCE(t)
	resp = web.Authorize(t, testserver.AuthorizeQuery("admin-ui", adminRedirect, mfaScope, p, nil))
	loc := testserver.Location(t, resp)
	if loc.Path != "/login" || loc.Query().Get("authRequest") == "" {
		t.Fatalf("authorize: Location = %s", loc)
	}
	resp, body = web.Get(t, loc.RequestURI())
	status(t, resp, http.StatusOK, "login with an authorization request")
	if csp := resp.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "img-src 'self'; form-action 'self' https://admin.example.com;") {
		t.Fatalf("CSP = %q", csp)
	}
	if !strings.Contains(string(body), `<link rel="icon" href="/assets/favicon.svg" type="image/svg+xml">`) {
		t.Fatalf("login body has no icon link: %s", body)
	}
}
