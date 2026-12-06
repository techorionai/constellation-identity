package commands

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/techorionai/constellation-platform-go/audit"
	"github.com/techorionai/constellation-platform-go/executor"
	"github.com/techorionai/constellation-platform-go/transaction"

	"github.com/techorionai/constellation-identity/internal/domain"
	"github.com/techorionai/constellation-identity/internal/ports/manifests"
	"github.com/techorionai/constellation-identity/internal/ports/onetimetokens"
	"github.com/techorionai/constellation-identity/internal/ports/passwordhasher"
	"github.com/techorionai/constellation-identity/internal/ports/sessions"
	"github.com/techorionai/constellation-identity/internal/ports/userroles"
	"github.com/techorionai/constellation-identity/internal/ports/users"
)

// InviteDeps are the ports of the invite commands.
type InviteDeps struct {
	Issuer  string
	TTL     time.Duration
	Tokens  onetimetokens.Repository
	Users   users.Repository
	Session sessions.Repository
	Hasher  passwordhasher.Hasher
	Tx      transaction.Transactor
	// Audit writes the audit entries in the transaction of the change.
	Audit  audit.Writer
	Policy domain.SessionPolicy
	Log    *slog.Logger
	// Now is the clock. The default is time.Now.
	Now Clock
}

func (d *InviteDeps) defaults() {
	if d.Now == nil {
		d.Now = time.Now
	}
	if d.Log == nil {
		d.Log = slog.Default()
	}
}

// CreateUser is the input of the user creation.
type CreateUser struct {
	Email string
	Name  string
	// Origin is details.origin of the audit entries. The admin API sets none.
	Origin string
}

// CreateUserResult is the new user and the invite.
type CreateUserResult struct {
	User   domain.User
	Invite Link
}

// CreateUserCommand makes an invited user and an invite.
type CreateUserCommand struct{ d InviteDeps }

var _ executor.ExecutorWithReturn[CreateUser, CreateUserResult] = (*CreateUserCommand)(nil)

// NewCreateUser makes the command.
func NewCreateUser(d InviteDeps) *CreateUserCommand {
	d.defaults()
	return &CreateUserCommand{d: d}
}

// Execute makes the user and the invite in one transaction.
func (c *CreateUserCommand) Execute(ctx context.Context, in CreateUser) (CreateUserResult, error) {
	email, err := domain.NormalizeEmail(in.Email)
	if err != nil {
		return CreateUserResult{}, err
	}
	name, err := domain.CheckName(in.Name)
	if err != nil {
		return CreateUserResult{}, err
	}
	var res CreateUserResult
	err = c.d.Tx.WithinTx(ctx, func(ctx context.Context) error {
		now := c.d.Now().UTC()
		res.User = domain.User{
			ID: newUUID(), Email: email, Name: name, Status: domain.UserInvited, CreatedAt: now, UpdatedAt: now,
		}
		if err := c.d.Users.Create(ctx, res.User); err != nil {
			return createUserErr(err)
		}
		res.Invite, err = makeInvite(ctx, c.d, res.User.ID, now)
		if err != nil {
			return err
		}
		if err := writeAudit(ctx, c.d.Audit, now, ActionUserCreate, targetUser, res.User.ID,
			originDetails(in.Origin, map[string]any{"fields": []string{"email", "name"}})); err != nil {
			return err
		}
		return writeAudit(ctx, c.d.Audit, now, ActionInviteCreate, targetUser, res.User.ID, originDetails(in.Origin, nil))
	}, txName("create_user"))
	if err != nil {
		return CreateUserResult{}, wrapUserErr("create the user", err)
	}
	c.d.Log.InfoContext(ctx, "identity.user.created", "event", "identity.user.created", "user_id", res.User.ID)
	return res, nil
}

func makeInvite(ctx context.Context, d InviteDeps, userID string, now time.Time) (Link, error) {
	rec, value, err := newOneTimeToken(domain.PurposeInvite, userID, now, d.TTL)
	if err != nil {
		return Link{}, err
	}
	if err := d.Tokens.Create(ctx, rec); err != nil {
		return Link{}, err
	}
	return Link{URL: tokenLink(d.Issuer, "/invite", value), ExpiresAt: rec.ExpiresAt}, nil
}

// CreateInvite is the input of the invite creation.
type CreateInvite struct {
	UserID string
	// Origin is details.origin of the audit entry. The admin API sets none.
	Origin string
}

// CreateInviteCommand makes an invite for a user with the status invited.
type CreateInviteCommand struct{ d InviteDeps }

var _ executor.ExecutorWithReturn[CreateInvite, Link] = (*CreateInviteCommand)(nil)

// NewCreateInvite makes the command.
func NewCreateInvite(d InviteDeps) *CreateInviteCommand {
	d.defaults()
	return &CreateInviteCommand{d: d}
}

// Execute locks the user, checks the status, deletes the older unused invites,
// and makes a new invite. A disabled user gives ErrUserDisabled. An active user
// gives ErrUserNotInvited.
func (c *CreateInviteCommand) Execute(ctx context.Context, in CreateInvite) (Link, error) {
	var link Link
	err := c.d.Tx.WithinTx(ctx, func(ctx context.Context) error {
		user, err := c.d.Users.LockByID(ctx, in.UserID)
		if errors.Is(err, users.ErrNotFound) {
			return ErrUserNotFound
		}
		if err != nil {
			return err
		}
		switch user.Status {
		case domain.UserDisabled:
			return ErrUserDisabled
		case domain.UserInvited:
		default:
			return ErrUserNotInvited
		}
		if err := c.d.Tokens.DeleteUnusedInvites(ctx, user.ID); err != nil {
			return err
		}
		now := c.d.Now().UTC()
		link, err = makeInvite(ctx, c.d, user.ID, now)
		if err != nil {
			return err
		}
		return writeAudit(ctx, c.d.Audit, now, ActionInviteCreate, targetUser, user.ID, originDetails(in.Origin, nil))
	}, txName("create_invite"))
	if err != nil {
		return Link{}, wrapUserErr("create the invite", err)
	}
	c.d.Log.InfoContext(ctx, "identity.invite.created", "event", "identity.invite.created", "user_id", in.UserID)
	return link, nil
}

// AcceptInvite is the input of the invite form. The password is a secret.
type AcceptInvite struct {
	Token     string
	Password  string
	UserAgent string
	IP        string
}

// AcceptInviteCommand sets the password of an invited user and makes a session.
type AcceptInviteCommand struct{ d InviteDeps }

var _ executor.ExecutorWithReturn[AcceptInvite, IssuedSession] = (*AcceptInviteCommand)(nil)

// NewAcceptInvite makes the command.
func NewAcceptInvite(d InviteDeps) *AcceptInviteCommand {
	d.defaults()
	return &AcceptInviteCommand{d: d}
}

// Execute reads the token, checks the password, and hashes it. A token that is
// not valid gives ErrTokenInvalid before any hash runs. Then, in one
// transaction, it reads the user of the token, locks the user, checks that the
// user is invited, uses the token, sets the hash and the status active, and
// makes a session. The lock order is the same as in CreateInvite: the user
// first, then the tokens. A user that is not invited gives ErrTokenInvalid and
// the transaction rolls back, so the token stays unused.
func (c *AcceptInviteCommand) Execute(ctx context.Context, in AcceptInvite) (IssuedSession, error) {
	if err := checkTokenValid(ctx, c.d.Tokens, in.Token, domain.PurposeInvite, c.d.Now().UTC()); err != nil {
		return IssuedSession{}, wrapUserErr("accept the invite", err)
	}
	hash, err := preparePassword(ctx, c.d.Hasher, in.Password)
	if err != nil {
		return IssuedSession{}, err
	}
	var issued IssuedSession
	err = c.d.Tx.WithinTx(ctx, func(ctx context.Context) error {
		now := c.d.Now().UTC()
		userID, ok, err := c.d.Tokens.FindValid(ctx, domain.HashSecret(in.Token), domain.PurposeInvite, now)
		if err != nil {
			return err
		}
		if !ok {
			return ErrTokenInvalid
		}
		user, err := c.d.Users.LockByID(ctx, userID)
		if errors.Is(err, users.ErrNotFound) {
			return ErrTokenInvalid
		}
		if err != nil {
			return err
		}
		if user.Status != domain.UserInvited {
			return ErrTokenInvalid
		}
		if _, err := useToken(ctx, c.d.Tokens, in.Token, domain.PurposeInvite, now); err != nil {
			return err
		}
		if err := c.d.Users.Activate(ctx, user.ID, hash, now); err != nil {
			return err
		}
		issued, err = sessionIssuer{repo: c.d.Session, policy: c.d.Policy, now: c.d.Now}.issue(ctx, user.ID, in.UserAgent, in.IP, domain.MethodsPassword())
		if err != nil {
			return err
		}
		return writeAudit(ctx, c.d.Audit, now, ActionInviteAccept, targetUser, user.ID, originDetails(OriginInvite, nil))
	}, txName("accept_invite"))
	if err != nil {
		return IssuedSession{}, wrapUserErr("accept the invite", err)
	}
	c.d.Log.InfoContext(ctx, "identity.invite.accepted", "event", "identity.invite.accepted", "user_id", issued.UserID)
	return issued, nil
}

// InviteUserDeps are the ports of InviteUserCommand.
type InviteUserDeps struct {
	InviteDeps
	UserRoles userroles.Repository
	Manifests manifests.Repository
}

// InviteUser is the input of InviteUserCommand.
type InviteUser struct {
	Email string
	Name  string
	// Role is the role to give. Nil gives no role.
	Role *domain.RoleRef
	// Origin is details.origin of the audit entries.
	Origin string
}

// InviteUserResult is the result of InviteUserCommand. The link is a secret.
type InviteUserResult struct {
	UserID string
	// Email and Name are the normalized email and the name of the user.
	Email, Name string
	// InviteID names this invite. It is not stored in the token table. The send
	// of the email uses it as the idempotency key.
	InviteID string
	Link     Link
	// New is true if the command made the user.
	New bool
}

// InviteUserCommand makes an invited user, or renews the invite of an invited
// user, and gives a role, in one transaction. It is the use case of the
// operator command invite.
type InviteUserCommand struct{ d InviteUserDeps }

var _ executor.ExecutorWithReturn[InviteUser, InviteUserResult] = (*InviteUserCommand)(nil)

// NewInviteUser makes the command.
func NewInviteUser(d InviteUserDeps) *InviteUserCommand {
	d.defaults()
	return &InviteUserCommand{d: d}
}

// Execute checks the email, the name, and the role. An unknown role gives
// the problem role_unknown before the transaction, so that no user is made. In one
// transaction, it makes the user or locks the invited user, deletes the unused
// invites, makes an invite, and gives the role. It writes the entries
// identity:user:create (for a new user), identity:invite:create, and
// identity:user_role:assign (for a new role row). An active user gives
// ErrUserNotInvited. A disabled user gives ErrUserDisabled. A user that another
// run made at the same time gives ErrEmailTaken.
func (c *InviteUserCommand) Execute(ctx context.Context, in InviteUser) (InviteUserResult, error) {
	email, err := domain.NormalizeEmail(in.Email)
	if err != nil {
		return InviteUserResult{}, err
	}
	name, err := domain.CheckName(in.Name)
	if err != nil {
		return InviteUserResult{}, err
	}
	role := in.Role
	if role != nil && *role == domain.UserRole {
		// Each user has this role. It has no row, so the command writes nothing.
		role = nil
	}
	if role != nil {
		if _, err := c.d.Manifests.Role(ctx, *role); errors.Is(err, manifests.ErrNotFound) {
			return InviteUserResult{}, errRoleUnknown()
		} else if err != nil {
			return InviteUserResult{}, fmt.Errorf("get the role: %w", err)
		}
	}
	res := InviteUserResult{InviteID: newUUID()}
	err = c.d.Tx.WithinTx(ctx, func(ctx context.Context) error {
		now := c.d.Now().UTC()
		user, err := c.d.Users.GetByEmail(ctx, email)
		switch {
		case errors.Is(err, users.ErrNotFound):
			user = domain.User{
				ID: newUUID(), Email: email, Name: name, Status: domain.UserInvited, CreatedAt: now, UpdatedAt: now,
			}
			if err := c.d.Users.Create(ctx, user); err != nil {
				return createUserErr(err)
			}
			res.New = true
			if err := writeAudit(ctx, c.d.Audit, now, ActionUserCreate, targetUser, user.ID,
				originDetails(in.Origin, map[string]any{"fields": []string{"email", "name"}})); err != nil {
				return err
			}
		case err != nil:
			return err
		default:
			user, err = c.d.Users.LockByID(ctx, user.ID)
			if err != nil {
				return err
			}
			switch user.Status {
			case domain.UserDisabled:
				return ErrUserDisabled
			case domain.UserInvited:
			default:
				return ErrUserNotInvited
			}
			if err := c.d.Tokens.DeleteUnusedInvites(ctx, user.ID); err != nil {
				return err
			}
		}
		res.UserID, res.Email, res.Name = user.ID, user.Email, user.Name
		res.Link, err = makeInvite(ctx, c.d.InviteDeps, user.ID, now)
		if err != nil {
			return err
		}
		if err := writeAudit(ctx, c.d.Audit, now, ActionInviteCreate, targetUser, user.ID,
			originDetails(in.Origin, map[string]any{"inviteId": res.InviteID})); err != nil {
			return err
		}
		if role == nil {
			return nil
		}
		added, err := c.d.UserRoles.Assign(ctx, user.ID, *role, domain.AssignmentAPI)
		if err != nil {
			return err
		}
		if !added {
			return nil
		}
		return writeAudit(ctx, c.d.Audit, now, ActionUserRoleAssign, targetUser, user.ID,
			originDetails(in.Origin, map[string]any{"role": role.String()}))
	}, txName("invite_user"))
	if err != nil {
		return InviteUserResult{}, wrapUserErr("invite the user", err)
	}
	c.d.Log.InfoContext(ctx, "identity.invite.created", "event", "identity.invite.created", "user_id", res.UserID, "invite_id", res.InviteID)
	return res, nil
}
