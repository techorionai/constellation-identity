package commands

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/techorionai/constellation-platform-go/audit"
	"github.com/techorionai/constellation-platform-go/auth"
	"github.com/techorionai/constellation-platform-go/transaction"

	"github.com/techorionai/constellation-identity/internal/domain"
	"github.com/techorionai/constellation-identity/internal/ports/tokensigner"
)

// The internal token has one audience and one scope. The pairs in the allow-list
// are constants, so no caller can ask for another value.
const (
	InternalTokenAudience = "events"
	InternalTokenScope    = "events:event_type:register" //nolint:gosec // A scope name, not a credential.
	// InternalTokenAudienceEmail and InternalTokenScopeEmail are the pair for the
	// email service. The scope lets the service send a message and nothing else.
	InternalTokenAudienceEmail = "email"
	InternalTokenScopeEmail    = "email:message:send" //nolint:gosec // A scope name, not a credential.
	// internalTokenGrant is the value of details.grant of the audit entry.
	internalTokenGrant = "internal"
	// internalTokenMargin is the time before exp at which the source makes a new
	// token.
	internalTokenMargin = 30 * time.Second
)

// ErrInternalTokenRefused means that the caller asked for an audience or a scope
// that the internal token source does not make.
var ErrInternalTokenRefused = errors.New("the internal token source makes a token only for the pairs events with events:event_type:register and email with email:message:send")

// internalTokenAllowList has the scope of each audience that the source makes a
// token for. Each audience has one scope, so the audience is the key of the
// kept tokens.
var internalTokenAllowList = map[string]string{
	InternalTokenAudience:      InternalTokenScope,
	InternalTokenAudienceEmail: InternalTokenScopeEmail,
}

// internalTokenEntry is the token that the source kept for one pair.
type internalTokenEntry struct {
	token string
	exp   time.Time
}

// InternalTokenSourceDeps are the ports of the source.
type InternalTokenSourceDeps struct {
	Issuer string
	Keys   KeySource
	Signer tokensigner.Signer
	// Tx and Audit write the audit entry of each token. A source with no writer
	// makes no token.
	Tx    transaction.Transactor
	Audit audit.Writer
	Log   *slog.Logger
	// Now is the clock. The default is time.Now.
	Now func() time.Time
	// NewID makes the jti of a token. The default is a random UUID.
	NewID func() string
}

// InternalTokenSource makes the access token that the identity service uses to
// register its event types with the events service and to send email with the
// email service. It is the only token that the service makes with no client
// row. It applies the rules of the token endpoint: the claims of a service
// token, one audience, one scope, and one audit entry for each token. It keeps
// one token for each pair of audience and scope, in memory only. It implements
// auth.TokenSource.
type InternalTokenSource struct {
	d InternalTokenSourceDeps

	mu      sync.Mutex
	entries map[string]internalTokenEntry
}

var _ auth.TokenSource = (*InternalTokenSource)(nil)

// NewInternalTokenSource makes the source.
func NewInternalTokenSource(d InternalTokenSourceDeps) (*InternalTokenSource, error) {
	if d.Issuer == "" || d.Keys == nil || d.Signer == nil || d.Tx == nil || d.Audit == nil {
		return nil, errors.New("the internal token source needs the issuer, the keys, the signer, the transactor, and the audit writer")
	}
	if d.Log == nil {
		d.Log = slog.Default()
	}
	if d.Now == nil {
		d.Now = time.Now
	}
	if d.NewID == nil {
		d.NewID = func() string { return uuid.NewString() }
	}
	return &InternalTokenSource{d: d, entries: map[string]internalTokenEntry{}}, nil
}

// Token returns a token for a pair of the allow-list: the audience events with
// the scope events:event_type:register, or the audience email with the scope
// email:message:send. It returns ErrInternalTokenRefused, and makes no token,
// for another pair. It keeps one token for each pair. It writes the audit entry
// before it returns a new token. If the write fails, it returns an error and no
// token.
func (s *InternalTokenSource) Token(ctx context.Context, audience string, scopes ...string) (string, error) {
	scope, ok := internalTokenAllowList[audience]
	if !ok || len(scopes) != 1 || scopes[0] != scope {
		return "", ErrInternalTokenRefused
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.d.Now()
	if e, ok := s.entries[audience]; ok && e.token != "" && now.Before(e.exp.Add(-internalTokenMargin)) {
		return e.token, nil
	}
	delete(s.entries, audience)
	key, err := s.d.Keys.ActiveKey()
	if err != nil {
		return "", fmt.Errorf("internal token: no active signing key: %w", err)
	}
	claims := domain.ServiceToken{
		Issuer: s.d.Issuer, Audience: audience, ClientID: domain.ReservedClientID, App: domain.IdentityApp,
		Scopes: []string{scope}, Now: now, JTI: s.d.NewID(),
	}
	signed, err := s.d.Signer.Sign(key, claims.Claims(), map[string]any{"typ": domain.AccessTokenType})
	if err != nil {
		return "", errors.New("internal token: the signing failed")
	}
	expires := now.Add(domain.AccessTokenLifetime)
	// The entry is written before the token leaves the source. It has the jti
	// and never the token text.
	actorCtx := asClient(ctx, domain.ReservedClientID, auth.PrincipalService)
	err = entryAuditor{tx: s.d.Tx, w: s.d.Audit, log: s.d.Log}.success(actorCtx, "audit_internal_token", now,
		ActionTokenIssue, targetClient, domain.ReservedClientID, map[string]any{
			"grant": internalTokenGrant, "clientId": domain.ReservedClientID, "audience": audience,
			"scopes": []string{scope}, "jti": claims.JTI, "expiresAt": expires.UTC().Format(time.RFC3339),
		})
	if err != nil {
		return "", fmt.Errorf("internal token: write the audit entry: %w", err)
	}
	s.entries[audience] = internalTokenEntry{token: signed, exp: expires}
	return signed, nil
}
