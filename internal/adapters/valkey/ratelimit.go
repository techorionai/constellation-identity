package valkey

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	valkeygo "github.com/valkey-io/valkey-go"

	"github.com/techorionai/constellation-identity/internal/ports/ratelimit"
)

// RateLimiter is the adapter of the port ratelimit. The counters are plain
// Valkey keys. The adapter does not use a script, because the server ACL
// denies scripts.
type RateLimiter struct {
	client  valkeygo.Client
	keys    KeyMaker
	timeout time.Duration
}

var _ ratelimit.Limiter = (*RateLimiter)(nil)

// NewRateLimiter makes the limiter. timeout is the limit of one call.
func NewRateLimiter(client valkeygo.Client, keys KeyMaker, timeout time.Duration) *RateLimiter {
	return &RateLimiter{client: client, keys: keys, timeout: callLimit(timeout)}
}

// Allow counts one request in one MULTI/EXEC transaction. PEXPIRE with NX sets
// the life at the first request of the window only, and it runs in the same
// transaction as INCR. Thus a counter never exists without an expiry.
func (l *RateLimiter) Allow(ctx context.Context, rule ratelimit.Rule, key string) (ratelimit.Decision, error) {
	start := time.Now()
	d, cause, err := l.allow(ctx, rule, key)
	if err != nil {
		return ratelimit.Decision{}, &ratelimit.StoreError{
			Cause: cause, Elapsed: time.Since(start), Err: fmt.Errorf("count request: %w", err),
		}
	}
	return d, nil
}

// causeOf gives the cause of an error. The first match wins. A nil reply and a
// wrong reply type are replies that the adapter cannot read. They are checked
// before a server error, because IsValkeyErr is false for a nil reply.
func causeOf(err error) string {
	var numErr *strconv.NumError
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return ratelimit.CauseTimeout
	case errors.Is(err, context.Canceled):
		return ratelimit.CauseCanceled
	case valkeygo.IsValkeyNil(err), valkeygo.IsParseErr(err), errors.As(err, &numErr):
		return ratelimit.CauseReply
	}
	if _, ok := valkeygo.IsValkeyErr(err); ok {
		return ratelimit.CauseServer
	}
	return ratelimit.CauseConnection
}

func (l *RateLimiter) allow(ctx context.Context, rule ratelimit.Rule, key string) (ratelimit.Decision, string, error) {
	ctx, cancel := context.WithTimeout(ctx, l.timeout)
	defer cancel()
	k := l.keys.Key("rl", rule.Name, digest(key))
	ms := max(rule.Window.Milliseconds(), 1)
	res := l.client.DoMulti(ctx,
		l.client.B().Multi().Build(),
		l.client.B().Incr().Key(k).Build(),
		l.client.B().Pexpire().Key(k).Milliseconds(ms).Nx().Build(),
		l.client.B().Pttl().Key(k).Build(),
		l.client.B().Exec().Build())
	for _, r := range res {
		if err := r.Error(); err != nil {
			return ratelimit.Decision{}, causeOf(err), err
		}
	}
	replies, err := res[len(res)-1].ToArray()
	if err != nil {
		return ratelimit.Decision{}, causeOf(err), err
	}
	count, pttl, cause, err := readReplies(replies)
	if err != nil {
		return ratelimit.Decision{}, cause, err
	}
	d := ratelimit.Decision{Allowed: count <= rule.Limit, Count: count}
	if !d.Allowed {
		if pttl <= 0 {
			pttl = ms
		}
		secs := max((pttl+999)/1000, 1)
		d.RetryAfter = time.Duration(secs) * time.Second
	}
	return d, "", nil
}

// readReplies reads the count and the PTTL from the 3 replies of the EXEC
// command. It also gives the cause of an error.
func readReplies(replies []valkeygo.ValkeyMessage) (count, pttl int64, cause string, err error) {
	if len(replies) != 3 {
		return 0, 0, ratelimit.CauseReply, fmt.Errorf("%d replies, want 3", len(replies))
	}
	count, err = replies[0].AsInt64()
	if err != nil {
		return 0, 0, ratelimit.CauseReply, err
	}
	pttl, err = replies[2].AsInt64()
	if err != nil {
		return 0, 0, ratelimit.CauseReply, err
	}
	return count, pttl, "", nil
}
