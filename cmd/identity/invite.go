package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/techorionai/constellation-identity/internal/app/commands"
	"github.com/techorionai/constellation-identity/internal/config"
	"github.com/techorionai/constellation-identity/internal/domain"
	"github.com/techorionai/constellation-identity/internal/ports/invitemail"
	"github.com/techorionai/constellation-identity/internal/services"
)

const inviteUsage = "usage: identity invite [--name <name>] [--timeout <duration>] [--print-link] <email> [<app>:<role>]"

// The range of the --timeout flag of invite.
const (
	inviteDefaultTimeout = 60 * time.Second
	inviteMinTimeout     = time.Second
	inviteMaxTimeout     = 10 * time.Minute
)

// runInvite makes the user with the email, or renews the invite of an invited
// user, gives the optional role, and sends the invite email through the email
// service. With --print-link it sends no email and prints the link to standard
// output. It never writes the link to the log or to standard error.
func runInvite(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("invite", flag.ContinueOnError)
	fs.SetOutput(stderr)
	name := fs.String("name", "", "name of a new user (default: the text of the email before @)")
	timeout := fs.Duration("timeout", inviteDefaultTimeout, "time limit of the command, from 1s to 10m")
	printLink := fs.Bool("print-link", false, "send no email and print the invite link")
	// The flags can be before or after the arguments.
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return 2
		}
		if fs.NArg() == 0 {
			break
		}
		pos = append(pos, fs.Arg(0))
		args = fs.Args()[1:]
	}
	if len(pos) < 1 || len(pos) > 2 {
		_, _ = fmt.Fprintln(stderr, inviteUsage)
		return 2
	}
	if *timeout < inviteMinTimeout || *timeout > inviteMaxTimeout {
		_, _ = fmt.Fprintln(stderr, "the --timeout value must be from 1s to 10m")
		return 2
	}
	addr, err := domain.NormalizeEmail(pos[0])
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "invite failed: %q is not a valid email address\n", pos[0])
		return 2
	}
	var role *domain.RoleRef
	if len(pos) == 2 {
		ref, err := domain.ParseRoleRef(pos[1])
		if err != nil {
			_, _ = fmt.Fprintln(stderr, inviteUsage)
			return 2
		}
		role = &ref
	}
	userName := *name
	if userName == "" {
		userName, _, _ = strings.Cut(addr, "@")
	}
	if userName, err = domain.CheckName(userName); err != nil {
		_, _ = fmt.Fprintln(stderr, "invite failed: the name must have 1 to 200 characters and no control character. Set it with --name")
		return 2
	}

	cfg, err := config.Load()
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "config error: %v\n", err)
		return 1
	}
	if !*printLink {
		if err := cfg.ValidateEmail(); err != nil {
			_, _ = fmt.Fprintf(stderr, "invite failed: %v\nSet the email variables, or use --print-link to get the link with no email.\n", err)
			return 1
		}
	}
	log := slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: cfg.LogLevel}))
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()

	res, err := services.InviteUser(ctx, cfg, addr, services.InviteOptions{Name: userName, Role: role, PrintLink: *printLink}, log)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "invite failed: %s\n", inviteErrorText(err, cfg.Email.From))
		return 1
	}
	if *name != "" && !res.New {
		_, _ = fmt.Fprintln(stderr, "note: the user exists, so --name is ignored and the name does not change")
	}
	switch {
	case *printLink:
		_, _ = fmt.Fprintln(stdout, res.Link)
	case res.New:
		_, _ = fmt.Fprintln(stdout, "invited")
	default:
		_, _ = fmt.Fprintln(stdout, "invited again")
	}
	return 0
}

// inviteErrorText gives the text of an error of the invite command. The text
// never has the invite link.
func inviteErrorText(err error, from string) string {
	const kept = " The user and the invite exist. Run the command again to send a new link."
	switch {
	case errors.Is(err, commands.ErrUserNotInvited):
		return "the user is active. Use assign-role to give a role to an active user"
	case errors.Is(err, commands.ErrUserDisabled):
		return "the user is disabled"
	case errors.Is(err, commands.ErrEmailTaken):
		return "another run made this user at the same time. Run the command again"
	case errors.Is(err, services.ErrNoActiveKey):
		return "the database has no active signing key. Start the identity service one time first, then run the command again"
	case errors.Is(err, invitemail.ErrSenderNotAllowed):
		return "the email service does not allow the sender. Make a sender rule for the app identity and the address " + from + "." + kept
	case errors.Is(err, invitemail.ErrSuppressed):
		return "the address is on the suppression list of the email service, so no email was sent." + kept
	case errors.Is(err, invitemail.ErrUnavailable):
		return "the email service is not available (" + err.Error() + ")." + kept
	case errors.Is(err, invitemail.ErrRejected):
		return "the email service rejected the request (" + err.Error() + "). If the status is 401, the service can have an old key list. Try again after some minutes." + kept
	}
	return roleErrorText(err)
}
