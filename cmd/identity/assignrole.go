package main

import (
	"fmt"
	"io"

	"github.com/techorionai/constellation-identity/internal/domain"
	"github.com/techorionai/constellation-identity/internal/services"
)

const assignRoleUsage = "usage: identity assign-role <email> <app>:<role>"

// runAssignRole gives a role to a user. It prints "assigned" or "already
// assigned". It exits with 1 for an unknown user, an unknown role, or an
// error, and with 2 for a usage error.
func runAssignRole(args []string, stdout, stderr io.Writer) int {
	if len(args) != 2 {
		_, _ = fmt.Fprintln(stderr, assignRoleUsage)
		return 2
	}
	cfg, log, ctx, stop, ref, code, ok := roleSetup(args, 2, assignRoleUsage, stderr)
	if !ok {
		return code
	}
	defer stop()
	status, added, err := services.AssignUserRole(ctx, cfg, args[0], ref, log)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "assign role failed: %s\n", roleErrorText(err))
		return 1
	}
	if status != domain.UserActive {
		_, _ = fmt.Fprintf(stderr, "note: the user status is %s\n", status)
	}
	if added {
		_, _ = fmt.Fprintln(stdout, "assigned")
	} else {
		_, _ = fmt.Fprintln(stdout, "already assigned")
	}
	return 0
}
