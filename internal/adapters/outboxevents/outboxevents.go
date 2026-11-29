// Package outboxevents writes the events of the identity service to the event
// outbox, in the transaction of the caller.
package outboxevents

import (
	"context"
	"fmt"

	"github.com/techorionai/constellation-platform-go/auth"
	"github.com/techorionai/constellation-platform-go/outbox"
	"github.com/techorionai/constellation-platform-go/transaction"

	"github.com/techorionai/constellation-identity/internal/domain"
	"github.com/techorionai/constellation-identity/internal/ports/tokenevents"
)

// App is the app key of the identity service. The source of its events is
// /identity.
const App = "identity"

// TypeAPITokenRevoked is the event type of the revoke of an API token.
const TypeAPITokenRevoked = "identity.api_token.revoked"

// SubjectPrefix is the start of the subject of an API token event.
const SubjectPrefix = "api-tokens/"

// RevokedData is the data of the event identity.api_token.revoked. It has the
// IDs and the reason only. It never has a token value, a hash, a name, or a
// scope.
type RevokedData struct {
	TokenID string `json:"tokenId"`
	UserID  string `json:"userId"`
	Reason  string `json:"reason"`
}

// Writer writes the events in the transaction of the context. It wakes the relay
// after the commit. The relay also polls, so a missed wake delays the event
// only.
type Writer struct {
	events outbox.Writer
	tx     transaction.Transactor
	notify func()
}

var _ tokenevents.Writer = (*Writer)(nil)

// New makes the writer. notify can be nil. The subcommand reset-mfa has no
// relay, so it passes nil. A running service relay publishes its rows.
func New(events outbox.Writer, tx transaction.Transactor, notify func()) (*Writer, error) {
	if events == nil || tx == nil {
		return nil, fmt.Errorf("outboxevents: the event writer and the transactor are required")
	}
	return &Writer{events: events, tx: tx, notify: notify}, nil
}

// BuildRevoked makes the event of one revoked token. The actor follows the
// principal of the context, as the actor of an audit entry does. Without a
// principal, the actor is the identity service.
func BuildRevoked(ctx context.Context, reason string, t domain.RevokedAPIToken) outbox.Event {
	actor := outbox.ServiceActor(App)
	if p, ok := auth.PrincipalFromContext(ctx); ok {
		actor = outbox.ActorFromPrincipal(p)
	}
	return outbox.Event{
		Type:    TypeAPITokenRevoked,
		Subject: SubjectPrefix + t.ID,
		Data:    RevokedData{TokenID: t.ID, UserID: t.UserID, Reason: reason},
		Actor:   actor,
	}
}

// Revoked writes one event for each token. It returns an error, and writes no
// row, for a reason that is not in the contract.
func (w *Writer) Revoked(ctx context.Context, reason string, tokens ...domain.RevokedAPIToken) error {
	if len(tokens) == 0 {
		return nil
	}
	switch reason {
	case domain.RevokeReasonUser, domain.RevokeReasonAdmin, domain.RevokeReasonUserDisabled,
		domain.RevokeReasonLoginMethodRemoved, domain.RevokeReasonIdentityLinkGone:
	default:
		return fmt.Errorf("outboxevents: unknown revoke reason %q", reason)
	}
	events := make([]outbox.Event, 0, len(tokens))
	for _, t := range tokens {
		events = append(events, BuildRevoked(ctx, reason, t))
	}
	if err := w.events.Write(ctx, events...); err != nil {
		return fmt.Errorf("write the revoke events: %w", err)
	}
	if w.notify != nil {
		w.tx.AfterCommit(ctx, func(context.Context) { w.notify() })
	}
	return nil
}
