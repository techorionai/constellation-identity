package pages_test

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/techorionai/constellation-platform-go/executor"

	"github.com/techorionai/constellation-identity/internal/app/commands"
	"github.com/techorionai/constellation-identity/internal/app/queries"
	"github.com/techorionai/constellation-identity/internal/config"
	"github.com/techorionai/constellation-identity/internal/handlers/http/pages"
	"github.com/techorionai/constellation-identity/resources/test/mock"
)

const iconLink = `<link rel="icon" href="/assets/favicon.svg" type="image/svg+xml">`

func getIcon(t *testing.T, path string) *httptest.ResponseRecorder {
	t.Helper()
	h, err := pages.New(pages.Deps{})
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	h.Routes().ServeHTTP(rec, newRequest(http.MethodGet, path, nil))
	return rec
}

// U4 and U5: the favicon routes give the same SVG with the same headers.
func TestIssue41_U4_U5_Favicon(t *testing.T) {
	want, err := os.ReadFile("assets/favicon.svg")
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/assets/favicon.svg", "/favicon.ico"} {
		rec := getIcon(t, path)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: status = %d", path, rec.Code)
		}
		hd := rec.Header()
		if hd.Get("Content-Type") != "image/svg+xml" || hd.Get("Cache-Control") != "public, max-age=86400" ||
			hd.Get("X-Content-Type-Options") != "nosniff" || hd.Get("Referrer-Policy") != "no-referrer" ||
			!strings.Contains(hd.Get("Content-Security-Policy"), "img-src 'self'") {
			t.Errorf("%s: headers = %v", path, hd)
		}
		// The body is the embedded file, byte for byte.
		if !bytes.Equal(rec.Body.Bytes(), want) {
			t.Errorf("%s: body is not the bytes of assets/favicon.svg", path)
		}
	}
	if !strings.HasPrefix(string(want), "<svg") {
		t.Errorf("the icon file is not an SVG")
	}
}

// U7: the favicon routes work with passkeys off (the default of this Deps).
func TestIssue41_U7_PasskeysOff(t *testing.T) {
	for _, path := range []string{"/assets/favicon.svg", "/favicon.ico"} {
		if rec := getIcon(t, path); rec.Code != http.StatusOK {
			t.Errorf("%s: status = %d", path, rec.Code)
		}
	}
}

// U8: the favicon routes use no page rate limit bucket. The limiter denies
// each call, so a route in a bucket would give 429. The control route /invite
// uses a bucket and gives 429.
func TestIssue41_U8_NoRateLimit(t *testing.T) {
	rl := &mock.RateLimiter{Deny: true}
	rules := config.DefaultRateRules()
	for name, r := range rules {
		r.Limit = 2
		rules[name] = r
	}
	limits, err := commands.NewRateLimits(commands.RateLimitsDeps{Limiter: rl, Rules: rules})
	if err != nil {
		t.Fatal(err)
	}
	h, err := pages.New(pages.Deps{RateLimits: limits})
	if err != nil {
		t.Fatal(err)
	}
	routes := h.Routes()
	for i := 0; i < 5; i++ {
		for _, path := range []string{"/favicon.ico", "/assets/favicon.svg"} {
			rec := httptest.NewRecorder()
			routes.ServeHTTP(rec, newRequest(http.MethodGet, path, nil))
			if rec.Code != http.StatusOK {
				t.Fatalf("%s request %d: status = %d", path, i, rec.Code)
			}
		}
	}
	if len(rl.Calls) != 0 {
		t.Fatalf("the icon routes used the limiter: %+v", rl.Calls)
	}
	rec := httptest.NewRecorder()
	routes.ServeHTTP(rec, newRequest(http.MethodGet, "/invite?token=x", nil))
	if rec.Code != http.StatusTooManyRequests || len(rl.Calls) != 1 {
		t.Fatalf("control: status = %d, calls = %d", rec.Code, len(rl.Calls))
	}
}

// U3: the form-action variants keep img-src before form-action.
func TestIssue41_U3_Variants(t *testing.T) {
	const want = "img-src 'self'; form-action 'self' https://demo.example.com;"
	for name, got := range map[string]string{
		"form action": pages.ContentSecurityPolicyWithFormAction("https://demo.example.com"),
		"script":      pages.ContentSecurityPolicyWithScript("https://demo.example.com"),
	} {
		if !strings.Contains(got, want) {
			t.Errorf("%s: policy = %q", name, got)
		}
	}
}

// U6: the login page, the setup page with a valid token, and an error page
// have the icon link one time.
func TestIssue41_U6_IconLink(t *testing.T) {
	h, err := pages.New(pages.Deps{
		CheckToken: executor.FuncWithReturn[queries.CheckOneTimeToken, bool](func(_ context.Context, q queries.CheckOneTimeToken) (bool, error) {
			return q.Token == "good", nil
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	routes := h.Routes()
	for _, tc := range []struct {
		path string
		code int
	}{
		{"/login", http.StatusOK},
		{"/setup?token=good", http.StatusOK},
		{"/setup?token=bad", http.StatusBadRequest},
	} {
		rec := httptest.NewRecorder()
		routes.ServeHTTP(rec, newRequest(http.MethodGet, tc.path, nil))
		if rec.Code != tc.code {
			t.Errorf("%s: status = %d, want %d", tc.path, rec.Code, tc.code)
		}
		if n := strings.Count(rec.Body.String(), iconLink); n != 1 {
			t.Errorf("%s: icon link count = %d", tc.path, n)
		}
	}
}

// U9: the TOTP setup page keeps the policy with img-src 'self' data:, for the
// QR code. The icon change does not remove data:.
func TestIssue41_U9_TOTPSetupCSP(t *testing.T) {
	routes, _ := passkeyPages(t, nil)
	session := &http.Cookie{Name: pages.CookieName, Value: "session"} //nolint:gosec // G124: a request cookie has no attributes.
	const want = "default-src 'none'; style-src 'self'; img-src 'self' data:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
	if got := csp(t, routes, "/account/totp", session); got != want {
		t.Errorf("CSP = %q, want %q", got, want)
	}
}

// U10: the icon has no active content and is small.
func TestIssue41_U10_SVGContent(t *testing.T) {
	body := getIcon(t, "/assets/favicon.svg").Body.String()
	if len(body) >= 1024 {
		t.Errorf("size = %d", len(body))
	}
	for _, bad := range []string{"<script", "<style", "<foreignObject", "href=", "javascript:"} {
		if strings.Contains(strings.ToLower(body), strings.ToLower(bad)) {
			t.Errorf("icon contains %q", bad)
		}
	}
	if regexp.MustCompile(`\son[a-z]+=`).MatchString(body) {
		t.Error("icon has an event attribute")
	}
}
