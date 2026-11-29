package commands

import (
	"context"
	"errors"
	"fmt"

	apperrors "github.com/techorionai/constellation-identity/internal/common/errors"
	"github.com/techorionai/constellation-identity/internal/domain"
	"github.com/techorionai/constellation-identity/internal/ports/tokenevents"
)

// errNoTokenEvents is the error of a use case that has no event writer.
var errNoTokenEvents = errors.New("the use case has no token event writer")

// writeTokenRevoked writes the event identity.api_token.revoked for each token,
// in the transaction of the caller. A nil writer is a wiring error. It gives an
// error and rolls back the revoke, so that no revoke passes with no event. An
// error of the writer rolls back the revoke too, because the services that cache
// the token need the event.
func writeTokenRevoked(ctx context.Context, w tokenevents.Writer, reason string, tokens ...domain.RevokedAPIToken) error {
	if len(tokens) == 0 {
		return nil
	}
	if w == nil {
		return apperrors.NewUnavailable(errNoTokenEvents, "The event cannot be written.")
	}
	if err := w.Revoked(ctx, reason, tokens...); err != nil {
		return apperrors.NewUnavailable(fmt.Errorf("write the revoke event: %w", err), "The event cannot be written.")
	}
	return nil
}
