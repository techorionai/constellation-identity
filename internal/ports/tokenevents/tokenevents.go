// Package tokenevents is the port that writes the events of API token changes.
package tokenevents

import (
	"context"

	"github.com/techorionai/constellation-identity/internal/domain"
)

// Writer writes the event identity.api_token.revoked. A call joins the
// transaction in the context. The events and the revoke commit or roll back
// together.
type Writer interface {
	// Revoked writes one event for each token. The reason is one of the
	// domain.RevokeReason values. A call with no token writes nothing.
	Revoked(ctx context.Context, reason string, tokens ...domain.RevokedAPIToken) error
}
