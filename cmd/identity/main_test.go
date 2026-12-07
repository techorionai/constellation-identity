package main

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/techorionai/constellation-identity/internal/app/commands"
	apperrors "github.com/techorionai/constellation-identity/internal/common/errors"
)

// U11: the healthcheck gives exit code 0 for 200 and 1 for 503.
func TestU11_Healthcheck(t *testing.T) {
	for _, tt := range []struct {
		status int
		want   int
	}{{http.StatusOK, 0}, {http.StatusServiceUnavailable, 1}} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/readyz" {
				t.Errorf("path = %s", r.URL.Path)
			}
			w.WriteHeader(tt.status)
		}))
		var out, errOut bytes.Buffer
		got := healthcheck(context.Background(), srv.URL+"/readyz", &out, &errOut)
		srv.Close()
		if got != tt.want {
			t.Errorf("status %d: exit = %d, want %d", tt.status, got, tt.want)
		}
	}
}

func TestHealthcheckNoServer(t *testing.T) {
	var out, errOut bytes.Buffer
	if got := healthcheck(context.Background(), "http://127.0.0.1:1/readyz", &out, &errOut); got != 1 {
		t.Fatalf("exit = %d, want 1", got)
	}
}

func TestHealthcheckUsesAdminPort(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	defer srv.Close()
	addr := srv.Listener.Addr().String()
	t.Setenv("IDENTITY_ADMIN__ADDR", ":"+addr[strings.LastIndex(addr, ":")+1:])
	var out, errOut bytes.Buffer
	if got := run([]string{"healthcheck"}, &out, &errOut); got != 0 {
		t.Fatalf("exit = %d, stderr %s", got, errOut.String())
	}
}

// U14: rotate-signing-keys without --force gives exit code 2 and changes nothing.
func TestU14_RotateWithoutForce(t *testing.T) {
	// No env variable is set, so a call to the database would fail with exit code 1.
	var out, errOut bytes.Buffer
	if got := run([]string{"rotate-signing-keys"}, &out, &errOut); got != 2 {
		t.Fatalf("exit = %d, want 2", got)
	}
	if !strings.Contains(out.String(), "--force") || !strings.Contains(out.String(), "Nothing changed") {
		t.Fatalf("output = %q", out.String())
	}
}

// R1: the output says that the new key is active at once.
func TestRotatedMessage(t *testing.T) {
	if strings.Contains(rotatedMessage, "next start") {
		t.Fatalf("message = %q", rotatedMessage)
	}
	for _, want := range []string{"The new key is active", "cache reload"} {
		if !strings.Contains(rotatedMessage, want) {
			t.Fatalf("message %q does not have %q", rotatedMessage, want)
		}
	}
}

func TestUnknownCommand(t *testing.T) {
	var out, errOut bytes.Buffer
	if got := run([]string{"nope"}, &out, &errOut); got != 2 {
		t.Fatalf("exit = %d, want 2", got)
	}
}

// U11: unlock-login needs exactly one argument.
func TestU11_UnlockLoginArguments(t *testing.T) {
	for _, args := range [][]string{{"unlock-login"}, {"unlock-login", "a@example.com", "b@example.com"}} {
		var out, errOut bytes.Buffer
		if got := run(args, &out, &errOut); got != 2 {
			t.Fatalf("%v: exit = %d, want 2", args, got)
		}
		if !strings.Contains(errOut.String(), "usage: identity unlock-login <email>") {
			t.Fatalf("%v: stderr = %q", args, errOut.String())
		}
	}
}

// U17: reset-mfa needs exactly one argument.
func TestU17_ResetMFAArguments(t *testing.T) {
	for _, args := range [][]string{{"reset-mfa"}, {"reset-mfa", "a@example.com", "b@example.com"}} {
		var out, errOut bytes.Buffer
		if got := run(args, &out, &errOut); got != 2 {
			t.Fatalf("%v: exit = %d, want 2", args, got)
		}
		if !strings.Contains(errOut.String(), "usage: identity reset-mfa <email>") {
			t.Fatalf("%v: stderr = %q", args, errOut.String())
		}
	}
}

// U1: assign-role needs exactly 2 arguments.
func TestIssue37_U1_AssignRoleArguments(t *testing.T) {
	for _, args := range [][]string{{"assign-role"}, {"assign-role", "a@example.com"}, {"assign-role", "a@example.com", "helpdesk:admin", "x"}} {
		var out, errOut bytes.Buffer
		if got := run(args, &out, &errOut); got != 2 {
			t.Fatalf("%v: exit = %d, want 2", args, got)
		}
		if !strings.Contains(errOut.String(), "usage: identity assign-role <email> <app>:<role>") {
			t.Fatalf("%v: stderr = %q", args, errOut.String())
		}
	}
}

// U2: the role format is checked before the config is loaded.
func TestIssue37_U2_RoleFormat(t *testing.T) {
	for _, cmd := range []string{"assign-role", "revoke-role"} {
		for _, role := range []string{"helpdesk", "Helpdesk:Admin"} {
			var out, errOut bytes.Buffer
			if got := run([]string{cmd, "a@example.com", role}, &out, &errOut); got != 2 {
				t.Fatalf("%s %s: exit = %d, want 2", cmd, role, got)
			}
			if !strings.Contains(errOut.String(), "usage: identity "+cmd) || strings.Contains(errOut.String(), "config error") {
				t.Fatalf("%s %s: stderr = %q", cmd, role, errOut.String())
			}
		}
	}
}

// U3: revoke-role and list-roles need the right number of arguments.
func TestIssue37_U3_RevokeAndListArguments(t *testing.T) {
	cases := map[string][]string{
		"usage: identity revoke-role": {"revoke-role", "a@example.com"},
		"usage: identity list-roles":  {"list-roles"},
	}
	for want, args := range cases {
		for _, extra := range [][]string{nil, {"x", "y", "z"}} {
			var out, errOut bytes.Buffer
			in := append(slices.Clone(args), extra...)
			if got := run(in, &out, &errOut); got != 2 {
				t.Fatalf("%v: exit = %d, want 2", in, got)
			}
			if !strings.Contains(errOut.String(), want) {
				t.Fatalf("%v: stderr = %q", in, errOut.String())
			}
		}
	}
}

// R2: roleErrorText gives the text "the user does not have the role" only for
// the error of a role that the user does not hold.
func TestIssue37_R2_RoleErrorText(t *testing.T) {
	if got := roleErrorText(commands.ErrUserRoleNotHeld); got != "the user does not have the role" {
		t.Fatalf("held error: %q", got)
	}
	other := apperrors.NewNotFound("the user does not exist")
	if got := roleErrorText(other); got != "the user does not exist" {
		t.Fatalf("other not found error: %q", got)
	}
}

// Issue51_U6: a value of IDENTITY_VALKEY_CALL_TIMEOUT out of the range stops the
// start before any connection.
func TestIssue51_U6_ValkeyCallTimeoutStartup(t *testing.T) {
	t.Setenv("IDENTITY_ISSUER", "https://id.example.com")
	t.Setenv("IDENTITY_DATABASE__URL", "postgres://u:p@localhost/identity")
	t.Setenv("IDENTITY_DATABASE__NAME", "identity")
	t.Setenv("IDENTITY_VALKEY__ADDRESS", "localhost:6379")
	t.Setenv("IDENTITY_VALKEY__KEY_PREFIX", "identity")
	t.Setenv("IDENTITY_SECRETS__MASTER_KEY", "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=")
	t.Setenv("IDENTITY_SECRETS__MASTER_KEY_ID", "k1")
	t.Setenv("IDENTITY_EVENTS__URL", "https://events.example.com")
	t.Setenv("IDENTITY_VALKEY_CALL_TIMEOUT", "9s")
	var out, errOut bytes.Buffer
	if got := run(nil, &out, &errOut); got != 1 {
		t.Fatalf("exit = %d, want 1", got)
	}
	if !strings.Contains(errOut.String(), "IDENTITY_VALKEY_CALL_TIMEOUT") {
		t.Fatalf("stderr = %q", errOut.String())
	}
}
