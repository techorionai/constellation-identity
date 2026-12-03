package main

import (
	"fmt"
	"io"

	"github.com/techorionai/constellation-identity/internal/services"
)

const revokeRoleUsage = "usage: identity revoke-role <email> <app>:<role>"

// runRevokeRole removes a role from a user. It prints "revoked". It exits with
// 1 for an unknown user, a role that the user does not hold, the implicit role,
// the last admin, or an error, and with 2 for a usage error.
func runRevokeRole(args []string, stdout, stderr io.Writer) int {
	rc, code := roleSetup(args, 2, revokeRoleUsage, stderr)
	if rc == nil {
		return code
	}
	defer rc.stop()
	if err := services.RemoveUserRole(rc.ctx, rc.cfg, rc.email, rc.ref, rc.log); err != nil {
		_, _ = fmt.Fprintf(stderr, "revoke role failed: %s\n", roleErrorText(err))
		return 1
	}
	_, _ = fmt.Fprintln(stdout, "revoked")
	return 0
}
