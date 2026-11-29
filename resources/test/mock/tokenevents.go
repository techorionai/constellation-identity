package mock

import (
	"context"
	"sync"

	"github.com/techorionai/constellation-identity/internal/domain"
	"github.com/techorionai/constellation-identity/internal/ports/tokenevents"
)

// RevokedEvent is one event that TokenEvents recorded.
type RevokedEvent struct {
	Reason string
	Token  domain.RevokedAPIToken
}

// TokenEvents is a recorder of the revoke events of API tokens. It implements
// tokenevents.Writer.
type TokenEvents struct {
	mu     sync.Mutex
	Events []RevokedEvent
	// Err is returned by Revoked when it is set. No event is recorded.
	Err error
}

var _ tokenevents.Writer = (*TokenEvents)(nil)

// Revoked records one event for each token.
func (e *TokenEvents) Revoked(_ context.Context, reason string, tokens ...domain.RevokedAPIToken) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.Err != nil {
		return e.Err
	}
	for _, t := range tokens {
		e.Events = append(e.Events, RevokedEvent{Reason: reason, Token: t})
	}
	return nil
}
