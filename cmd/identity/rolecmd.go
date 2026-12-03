package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os/signal"
	"syscall"

	apperrors "github.com/techorionai/constellation-identity/internal/common/errors"

	"github.com/techorionai/constellation-identity/internal/app/commands"
	"github.com/techorionai/constellation-identity/internal/config"
	"github.com/techorionai/constellation-identity/internal/domain"
	"github.com/techorionai/constellation-identity/internal/services"
)

// roleCmd has the shared state of a role subcommand.
type roleCmd struct {
	email string
	cfg   config.Config
	log   *slog.Logger
	ctx   context.Context
	stop  func()
	ref   domain.RoleRef
}

// roleSetup checks the argument count, parses the role in args[1] if the
// subcommand has 2 arguments, loads the config, and makes the logger and the
// context. It returns the exit code and a nil roleCmd if the subcommand must
// stop. The caller must call stop of a non-nil roleCmd.
func roleSetup(args []string, count int, usage string, stderr io.Writer) (*roleCmd, int) {
	if len(args) != count {
		_, _ = fmt.Fprintln(stderr, usage)
		return nil, 2
	}
	rc := &roleCmd{email: args[0]}
	if count == 2 {
		ref, err := domain.ParseRoleRef(args[1])
		if err != nil {
			_, _ = fmt.Fprintln(stderr, usage)
			return nil, 2
		}
		rc.ref = ref
	}
	cfg, err := config.Load()
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "config error: %v\n", err)
		return nil, 1
	}
	rc.cfg = cfg
	rc.log = slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: cfg.LogLevel}))
	rc.ctx, rc.stop = signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	return rc, 0
}

// roleErrorText gives the text of an error of a role subcommand.
func roleErrorText(err error) string {
	var pe *apperrors.ProblemError
	switch {
	case errors.Is(err, commands.ErrUserNotFound):
		return "no user has this email"
	case errors.Is(err, services.ErrRoleImplicit):
		return err.Error()
	case errors.As(err, &pe) && pe.Code == "role_unknown":
		return "the role is not in a published manifest. Start the service of the app first, then try again."
	case errors.As(err, &pe) && pe.Code == "last_admin":
		return "the user is the last active admin"
	case errors.Is(err, commands.ErrUserRoleNotHeld):
		return "the user does not have the role"
	}
	return err.Error()
}
