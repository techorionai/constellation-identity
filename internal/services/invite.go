package services

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/techorionai/constellation-platform-go/clients/email"
	clientpg "github.com/techorionai/constellation-platform-go/clients/postgres"
	platformsecrets "github.com/techorionai/constellation-platform-go/secrets"
	secretspg "github.com/techorionai/constellation-platform-go/secrets/postgres"
	transactionpg "github.com/techorionai/constellation-platform-go/transaction/postgres"

	"github.com/techorionai/constellation-identity/internal/adapters/emailservice"
	adapterjose "github.com/techorionai/constellation-identity/internal/adapters/jose"
	"github.com/techorionai/constellation-identity/internal/adapters/postgres"
	adaptersecrets "github.com/techorionai/constellation-identity/internal/adapters/secrets"
	"github.com/techorionai/constellation-identity/internal/app/commands"
	"github.com/techorionai/constellation-identity/internal/app/keys"
	"github.com/techorionai/constellation-identity/internal/config"
	"github.com/techorionai/constellation-identity/internal/domain"
	"github.com/techorionai/constellation-identity/internal/ports/invitemail"
)

// ErrNoActiveKey means the database has no active signing key. The command invite
// needs one to make the token for the email service. The identity service makes
// the first key when it starts.
var ErrNoActiveKey = errors.New("no active signing key")

// InviteOptions are the options of InviteUser.
type InviteOptions struct {
	// Name is the name of a new user.
	Name string
	// Role is the role to give. Nil gives no role.
	Role *domain.RoleRef
	// PrintLink makes the command send no email and return the link.
	PrintLink bool
}

// InviteResult is the result of InviteUser.
type InviteResult struct {
	// New is true if the command made the user.
	New bool
	// Link is the invite link. It is set only with PrintLink. It is a secret.
	Link string
}

// InviteUser makes the user with the email, or renews the invite of an invited
// user, gives the role, and sends the invite email through the email service.
// The audit entries have details.origin cli. It runs the migrations first. If
// the send fails, the user and the invite stay, and the error wraps one of the
// errors of the package invitemail. Without PrintLink, it checks for an active
// signing key before it changes any data, and it returns ErrNoActiveKey if
// none exists. The caller checks the email settings with ValidateEmail.
func InviteUser(ctx context.Context, cfg config.Config, address string, opts InviteOptions, log *slog.Logger) (InviteResult, error) {
	db, err := clientpg.New(ctx, cfg.Database)
	if err != nil {
		return InviteResult{}, fmt.Errorf("connect to PostgreSQL: %w", err)
	}
	defer db.Close()
	if err := RunMigrations(ctx, db); err != nil {
		return InviteResult{}, err
	}
	// The command writes only the audit outbox rows. The relay of a running
	// service publishes them.
	cliAudit, err := newAuditWriter()
	if err != nil {
		return InviteResult{}, err
	}
	tx := transactionpg.NewTransactor(db.Pool)

	var mailer invitemail.Mailer
	if !opts.PrintLink {
		ring, err := platformsecrets.NewKeyRing(cfg.Secrets)
		if err != nil {
			return InviteResult{}, fmt.Errorf("master key: %w", err)
		}
		store := adaptersecrets.New(platformsecrets.NewService(ring, secretspg.NewRepository(db.Pool)))
		cache := keys.NewCache(postgres.NewSigningKeys(db.Pool), store, log)
		if err := cache.Reload(ctx); err != nil {
			return InviteResult{}, fmt.Errorf("load the signing keys: %w", err)
		}
		if !cache.HasActive() {
			return InviteResult{}, ErrNoActiveKey
		}
		src, err := commands.NewInternalTokenSource(commands.InternalTokenSourceDeps{
			Issuer: cfg.Issuer, Keys: cache, Signer: adapterjose.Signer{}, Tx: tx, Audit: cliAudit, Log: log,
		})
		if err != nil {
			return InviteResult{}, err
		}
		client, err := email.New(email.Config{URL: cfg.Email.URL, Timeout: cfg.Email.Timeout, AllowInsecureHTTP: cfg.Email.AllowInsecureHTTP},
			src, []string{commands.InternalTokenScopeEmail})
		if err != nil {
			return InviteResult{}, fmt.Errorf("email client: %w", err)
		}
		from, err := domain.NormalizeEmail(cfg.Email.From)
		if err != nil {
			return InviteResult{}, fmt.Errorf("%sEMAIL__FROM is not a valid email address", config.Prefix)
		}
		mailer = emailservice.New(client, emailservice.Config{From: from, FromName: cfg.Email.FromName, Issuer: cfg.Issuer})
	}

	cmd := commands.NewInviteUser(commands.InviteUserDeps{
		InviteDeps: commands.InviteDeps{
			Issuer: cfg.Issuer, TTL: cfg.Invite.TTL, Tokens: postgres.NewOneTimeTokens(db.Pool), Users: postgres.NewUsers(db.Pool),
			Tx: tx, Audit: cliAudit, Log: log,
		},
		UserRoles: postgres.NewUserRoles(db.Pool), Manifests: postgres.NewManifests(db.Pool),
	})
	res, err := cmd.Execute(ctx, commands.InviteUser{Email: address, Name: opts.Name, Role: opts.Role, Origin: commands.OriginCLI})
	if err != nil {
		return InviteResult{}, err
	}
	if opts.PrintLink {
		return InviteResult{New: res.New, Link: res.Link.URL}, nil
	}
	err = mailer.Send(ctx, invitemail.Invite{To: res.Email, Name: res.Name, Link: res.Link.URL, ExpiresAt: res.Link.ExpiresAt, InviteID: res.InviteID})
	if err != nil {
		return InviteResult{New: res.New}, err
	}
	// The record has the IDs only. It has no email address and no link.
	log.InfoContext(ctx, "identity.invite.sent", "event", "identity.invite.sent", "user_id", res.UserID, "invite_id", res.InviteID)
	return InviteResult{New: res.New}, nil
}
