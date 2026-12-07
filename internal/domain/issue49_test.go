package domain_test

import (
	"testing"

	"github.com/techorionai/constellation-identity/internal/domain"
)

// U1, U2, U3, U4, U17, U18: the home URL of an app link.
func TestIssue49_HomeURL(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   domain.ClientLink
		want string
	}{
		{"U1_post_logout", domain.ClientLink{PostLogoutRedirectURIs: []string{"http://localhost:8081/"}}, "http://localhost:8081/"},
		{"U2_login_origin", domain.ClientLink{LoginRedirectURIs: []string{"https://helpdesk.example.com/auth/callback"}}, "https://helpdesk.example.com"},
		{"U3_no_uri", domain.ClientLink{}, ""},
		{"U4_loopback_no_port", domain.ClientLink{LoginRedirectURIs: []string{"http://127.0.0.1/cb"}}, ""},
		{"U4_loopback_ipv6_no_port", domain.ClientLink{LoginRedirectURIs: []string{"http://[::1]/cb"}}, ""},
		{"U17_prefer_https", domain.ClientLink{PostLogoutRedirectURIs: []string{"http://localhost:8081/", "https://helpdesk.example.com/"}}, "https://helpdesk.example.com/"},
		{"U17_other_order", domain.ClientLink{PostLogoutRedirectURIs: []string{"https://helpdesk.example.com/", "http://localhost:8081/"}}, "https://helpdesk.example.com/"},
		{"U17_lowest_https", domain.ClientLink{PostLogoutRedirectURIs: []string{"https://b.example.com/", "https://a.example.com/"}}, "https://a.example.com/"},
		{"U18_skip_no_port", domain.ClientLink{
			PostLogoutRedirectURIs: []string{"http://localhost/"},
			LoginRedirectURIs:      []string{"https://helpdesk.example.com/auth/callback"},
		}, "https://helpdesk.example.com"},
		{"skip_no_port_use_next", domain.ClientLink{PostLogoutRedirectURIs: []string{"http://127.0.0.1/", "http://127.0.0.1:9000/"}}, "http://127.0.0.1:9000/"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.in.HomeURL(); got != tc.want {
				t.Fatalf("HomeURL = %q, want %q", got, tc.want)
			}
		})
	}
}
