package commands

import (
	"context"
	"fmt"

	apperrors "github.com/techorionai/constellation-identity/internal/common/errors"
	"github.com/techorionai/constellation-identity/internal/domain"
	"github.com/techorionai/constellation-identity/internal/ports/tokenevents"
)

// writeTokenRevoked writes the event identity.api_token.revoked for each token,
// in the transaction of the caller. A nil writer writes no event: only a test
// builds a use case with no writer. An error rolls back the revoke, because the
// services that cache the token need the event.
func writeTokenRevoked(ctx context.Context, w tokenevents.Writer, reason string, tokens ...domain.RevokedAPIToken) error {
	if w == nil || len(tokens) == 0 {
		return nil
	}
	if err := w.Revoked(ctx, reason, tokens...); err != nil {
		return apperrors.NewUnavailable(fmt.Errorf("write the revoke event: %w", err), "The event cannot be written.")
	}
	return nil
}
