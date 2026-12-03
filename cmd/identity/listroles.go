package main

import (
	"fmt"
	"io"

	"github.com/techorionai/constellation-identity/internal/services"
)

const listRolesUsage = "usage: identity list-roles <email>"

// runListRoles prints one line for each role of a user: "<app>:<role> <source>".
// A role that is not in a published manifest has the suffix " pending". It
// exits with 1 for an unknown user or an error, and with 2 for a usage error.
func runListRoles(args []string, stdout, stderr io.Writer) int {
	if len(args) != 1 {
		_, _ = fmt.Fprintln(stderr, listRolesUsage)
		return 2
	}
	cfg, log, ctx, stop, _, code, ok := roleSetup(args, 1, listRolesUsage, stderr)
	if !ok {
		return code
	}
	defer stop()
	items, err := services.ListUserRoles(ctx, cfg, args[0], log)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "list roles failed: %s\n", roleErrorText(err))
		return 1
	}
	for _, x := range items {
		line := fmt.Sprintf("%s %s", x.Role, x.Source)
		if x.Pending {
			line += " pending"
		}
		_, _ = fmt.Fprintln(stdout, line)
	}
	return 0
}
