package ratelimit_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/techorionai/constellation-identity/internal/ports/ratelimit"
)

// U1: StoreError wraps an error and keeps the cause and the elapsed time.
func TestU1_StoreError(t *testing.T) {
	var err error = &ratelimit.StoreError{
		Cause: ratelimit.CauseTimeout, Elapsed: 2 * time.Second,
		Err: fmt.Errorf("count request: %w", context.DeadlineExceeded),
	}
	if err.Error() != "count request: context deadline exceeded" {
		t.Fatalf("Error() = %q", err.Error())
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("errors.Is must find the wrapped deadline")
	}
	wrapped := fmt.Errorf("outer: %w", err)
	var se *ratelimit.StoreError
	if !errors.As(wrapped, &se) || se.Cause != ratelimit.CauseTimeout || se.Elapsed != 2*time.Second {
		t.Fatalf("errors.As = %+v", se)
	}
}
