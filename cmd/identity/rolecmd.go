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

// roleSetup checks the arguments, loads the config, and makes the logger and
// the context of a role subcommand. The ok result is false when the subcommand
// must stop with the exit code.
func roleSetup(args []string, want int, usage string, stderr io.Writer) (cfg config.Config, log *slog.Logger, ctx context.Context, stop func(), ref domain.RoleRef, code int, ok bool) {
	if len(args) != want {
		_, _ = fmt.Fprintln(stderr, usage)
		return cfg, nil, nil, nil, ref, 2, false
	}
	if want == 2 {
		r, err := domain.ParseRoleRef(args[1])
		if err != nil {
			_, _ = fmt.Fprintln(stderr, usage)
			return cfg, nil, nil, nil, ref, 2, false
		}
		ref = r
	}
	cfg, err := config.Load()
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "config error: %v\n", err)
		return cfg, nil, nil, nil, ref, 1, false
	}
	log = slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: cfg.LogLevel}))
	ctx, stop = signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	return cfg, log, ctx, stop, ref, 0, true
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
	case apperrors.CodeOf(err) == apperrors.NotFound:
		return "the user does not have the role"
	}
	return err.Error()
}
