package services

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	clientpg "github.com/techorionai/constellation-platform-go/clients/postgres"
	transactionpg "github.com/techorionai/constellation-platform-go/transaction/postgres"

	"github.com/techorionai/constellation-identity/internal/adapters/postgres"
	"github.com/techorionai/constellation-identity/internal/app/commands"
	"github.com/techorionai/constellation-identity/internal/config"
	"github.com/techorionai/constellation-identity/internal/domain"
	"github.com/techorionai/constellation-identity/internal/ports/users"
)

// ErrRoleImplicit is the error of a remove of the implicit role identity:user.
var ErrRoleImplicit = errors.New("the role identity:user is implicit and cannot be removed")

// roleAdmin is an Admin use case of the operator subcommands with the user that
// has the email. Close frees the database connection.
type roleAdmin struct {
	admin *commands.Admin
	user  domain.User
	close func()
}

// openRoleAdmin connects to PostgreSQL, runs the migrations, finds the user,
// and builds the Admin use case with the audit writer of the CLI. It uses no
// Valkey and no events URL. It returns commands.ErrUserNotFound for an email
// that no user has.
func openRoleAdmin(ctx context.Context, cfg config.Config, email string, log *slog.Logger) (*roleAdmin, error) {
	db, err := clientpg.New(ctx, cfg.Database)
	if err != nil {
		return nil, fmt.Errorf("connect to PostgreSQL: %w", err)
	}
	fail := func(err error) (*roleAdmin, error) {
		db.Close()
		return nil, err
	}
	if err := RunMigrations(ctx, db); err != nil {
		return fail(err)
	}
	norm, err := domain.NormalizeEmail(email)
	if err != nil {
		return fail(commands.ErrUserNotFound)
	}
	userRepo := postgres.NewUsers(db.Pool)
	u, err := userRepo.GetByEmail(ctx, norm)
	if errors.Is(err, users.ErrNotFound) {
		return fail(commands.ErrUserNotFound)
	}
	if err != nil {
		return fail(fmt.Errorf("find the user: %w", err))
	}
	// The subcommand writes only the audit outbox row. The relay of a running
	// service publishes it.
	cliAudit, err := newAuditWriter()
	if err != nil {
		return fail(err)
	}
	admin := commands.NewAdmin(commands.AdminDeps{
		Users: userRepo, UserRoles: postgres.NewUserRoles(db.Pool), Manifests: postgres.NewManifests(db.Pool),
		Lock: postgres.NewAdminLock(db.Pool), Tx: transactionpg.NewTransactor(db.Pool), Audit: cliAudit, Log: log,
	})
	return &roleAdmin{admin: admin, user: u, close: db.Close}, nil
}

// AssignUserRole gives the role to the user with the email. It returns the
// status of the user and added. added is false if the user had the role. The
// audit entry has details.origin cli.
func AssignUserRole(ctx context.Context, cfg config.Config, email string, ref domain.RoleRef, log *slog.Logger) (domain.UserStatus, bool, error) {
	r, err := openRoleAdmin(ctx, cfg, email, log)
	if err != nil {
		return "", false, err
	}
	defer r.close()
	_, added, err := r.admin.AssignUserRole(ctx, AuditApp, r.user.ID, ref, commands.OriginCLI)
	return r.user.Status, added, err
}

// RemoveUserRole removes the role from the user with the email. The implicit
// role identity:user gives ErrRoleImplicit before the service opens the database. The audit entry has details.origin cli.
func RemoveUserRole(ctx context.Context, cfg config.Config, email string, ref domain.RoleRef, log *slog.Logger) error {
	if ref == domain.UserRole {
		return ErrRoleImplicit
	}
	r, err := openRoleAdmin(ctx, cfg, email, log)
	if err != nil {
		return err
	}
	defer r.close()
	return r.admin.RemoveUserRole(ctx, AuditApp, r.user.ID, ref, commands.OriginCLI)
}

// ListUserRoles returns all role assignments of the user with the email. It
// reads all pages of the admin use case.
func ListUserRoles(ctx context.Context, cfg config.Config, email string, log *slog.Logger) ([]domain.RoleAssignment, error) {
	r, err := openRoleAdmin(ctx, cfg, email, log)
	if err != nil {
		return nil, err
	}
	defer r.close()
	size := int32(200)
	page := commands.ListPage{Size: &size}
	var out []domain.RoleAssignment
	for {
		p, err := r.admin.ListUserRoles(ctx, r.user.ID, page)
		if err != nil {
			return nil, err
		}
		out = append(out, p.Items...)
		if p.Next == "" {
			return out, nil
		}
		page.Token = p.Next
	}
}
