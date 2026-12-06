package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/techorionai/constellation-identity/internal/app/commands"
	"github.com/techorionai/constellation-identity/internal/ports/invitemail"
	"github.com/techorionai/constellation-identity/internal/services"
)

func runInviteArgs(args ...string) (int, string, string) {
	var out, errOut bytes.Buffer
	code := run(append([]string{"invite"}, args...), &out, &errOut)
	return code, out.String(), errOut.String()
}

// Issue43_U16: the argument count and the role format give exit 2 and the usage
// text. The config is not loaded, so the text has no config error.
func TestIssue43_U16_Arguments(t *testing.T) {
	for _, args := range [][]string{
		{}, {"a@example.com", "helpdesk:admin", "x"}, {"a@example.com", "helpdesk"}, {"a@example.com", "Helpdesk:Admin"},
		{"--print-link"}, {"--unknown", "a@example.com"},
	} {
		code, out, errOut := runInviteArgs(args...)
		if code != 2 || out != "" || strings.Contains(errOut, "config error") {
			t.Fatalf("%v: exit = %d, stdout = %q, stderr = %q", args, code, out, errOut)
		}
		if !slices.Contains(args, "--unknown") && !strings.Contains(errOut, "usage: identity invite") {
			t.Fatalf("%v: stderr = %q", args, errOut)
		}
	}
}

// Issue43_U17: a --timeout out of the range gives exit 2.
func TestIssue43_U17_Timeout(t *testing.T) {
	for _, v := range []string{"0s", "999ms", "11m", "-1s"} {
		code, _, errOut := runInviteArgs("--timeout", v, "a@example.com")
		if code != 2 || !strings.Contains(errOut, "--timeout") || strings.Contains(errOut, "config error") {
			t.Fatalf("%s: exit = %d, stderr = %q", v, code, errOut)
		}
	}
}

// Issue43_U18: the text of each error. No text has a link.
func TestIssue43_U18_ErrorText(t *testing.T) {
	link := "https://id.example.com/invite?token=SECRET"
	tests := []struct {
		err  error
		want string
	}{
		{commands.ErrUserNotInvited, "assign-role"},
		{commands.ErrUserDisabled, "disabled"},
		{commands.ErrEmailTaken, "Run the command again"},
		{services.ErrNoActiveKey, "Start the identity service one time first"},
		{fmt.Errorf("%w: status 422 sender_not_allowed", invitemail.ErrSenderNotAllowed), "sender rule for the app identity and the address identity@example.com"},
		{invitemail.ErrSuppressed, "suppression list"},
		{fmt.Errorf("%w: status 503", invitemail.ErrUnavailable), "not available"},
		{fmt.Errorf("%w: status 401", invitemail.ErrRejected), "after some minutes"},
	}
	for _, tt := range tests {
		got := inviteErrorText(tt.err, "identity@example.com")
		if !strings.Contains(got, tt.want) || strings.Contains(got, link) || strings.Contains(got, "SECRET") {
			t.Errorf("%v: text = %q, want %q", tt.err, got, tt.want)
		}
	}
	if got := inviteErrorText(errors.New("other"), ""); got != "other" {
		t.Errorf("other: text = %q", got)
	}
}

// Issue43_U19: the command with no argument gives the usage line with invite.
func TestIssue43_U19_UsageText(t *testing.T) {
	code, _, errOut := runInviteArgs()
	if code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
	if !strings.Contains(errOut, "identity invite [--name <name>] [--timeout <duration>] [--print-link] <email> [<app>:<role>]") {
		t.Fatalf("stderr = %q, want the invite usage line", errOut)
	}
}

// Issue43_U23: a bad email or a bad name gives exit 2 and the rule. The config
// is not loaded.
func TestIssue43_U23_BadEmailOrName(t *testing.T) {
	for _, args := range [][]string{
		{"bad-address"}, {"--name", "a\x07b", "a@example.com"}, {"--name", strings.Repeat("x", 201), "a@example.com"},
	} {
		code, out, errOut := runInviteArgs(args...)
		if code != 2 || out != "" || strings.Contains(errOut, "config error") || !strings.Contains(errOut, "invite failed") {
			t.Fatalf("%v: exit = %d, stdout = %q, stderr = %q", args, code, out, errOut)
		}
	}
}

func readFile(name string) (string, error) {
	b, err := os.ReadFile(name) //nolint:gosec // G304: A fixed file name of the test.
	return string(b), err
}
