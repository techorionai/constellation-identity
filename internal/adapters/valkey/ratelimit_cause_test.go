package valkey

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"testing"

	valkeygo "github.com/valkey-io/valkey-go"

	"github.com/techorionai/constellation-identity/internal/ports/ratelimit"
)

// U2: the cause of each kind of error.
func TestU2_CauseOf(t *testing.T) {
	// A zero message has no type, so AsInt64 gives a parse error.
	var zero valkeygo.ValkeyMessage
	_, parseErr := zero.AsInt64()
	cases := []struct {
		name string
		err  error
		want string
	}{
		{"deadline", fmt.Errorf("x: %w", context.DeadlineExceeded), ratelimit.CauseTimeout},
		{"canceled", context.Canceled, ratelimit.CauseCanceled},
		{"server", &valkeygo.ValkeyError{}, ratelimit.CauseServer},
		{"nil reply", valkeygo.Nil, ratelimit.CauseReply},
		{"parse error", parseErr, ratelimit.CauseReply},
		{"num error", &strconv.NumError{Func: "ParseInt", Num: "x", Err: strconv.ErrSyntax}, ratelimit.CauseReply},
		{"net", &net.OpError{Op: "dial", Err: errors.New("refused")}, ratelimit.CauseConnection},
	}
	for _, c := range cases {
		if got := causeOf(c.err); got != c.want {
			t.Errorf("%s: cause = %q, want %q", c.name, got, c.want)
		}
	}
}

// U2: a reply that is not 3 replies has the cause reply.
func TestU2_ReadRepliesWrongLength(t *testing.T) {
	for _, n := range []int{0, 2, 4} {
		_, _, cause, err := readReplies(make([]valkeygo.ValkeyMessage, n))
		if err == nil || cause != ratelimit.CauseReply {
			t.Errorf("%d replies: cause = %q, err = %v", n, cause, err)
		}
	}
}
