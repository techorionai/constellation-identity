package pages_test

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/techorionai/constellation-identity/internal/handlers/http/pages"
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
	var bodies []string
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
		bodies = append(bodies, rec.Body.String())
	}
	if bodies[0] != bodies[1] || !strings.HasPrefix(bodies[0], "<svg") {
		t.Errorf("bodies differ or are not an SVG")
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

// U8: the favicon routes use no page rate limit bucket.
func TestIssue41_U8_NoRateLimit(t *testing.T) {
	h, err := pages.New(pages.Deps{})
	if err != nil {
		t.Fatal(err)
	}
	routes := h.Routes()
	for i := 0; i < 100; i++ {
		rec := httptest.NewRecorder()
		routes.ServeHTTP(rec, newRequest(http.MethodGet, "/favicon.ico", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("request %d: status = %d", i, rec.Code)
		}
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

// U6: the login page has the icon link one time. The other pages use the same
// header template, and the integration test I3 and the QA case E1 check them.
func TestIssue41_U6_IconLink(t *testing.T) {
	if n := strings.Count(getIcon(t, "/login").Body.String(), iconLink); n != 1 {
		t.Errorf("/login: icon link count = %d", n)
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
