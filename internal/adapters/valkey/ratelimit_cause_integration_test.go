//go:build integration

package valkey

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/techorionai/constellation-platform-go/resources/test/containers"
	valkeygo "github.com/valkey-io/valkey-go"

	"github.com/techorionai/constellation-identity/internal/ports/ratelimit"
)

func storeErr(t *testing.T, err error) *ratelimit.StoreError {
	t.Helper()
	var se *ratelimit.StoreError
	if !errors.As(err, &se) {
		t.Fatalf("err = %v, want a StoreError", err)
	}
	return se
}

var causeRule = ratelimit.Rule{Name: "token_ip", Limit: 10, Window: time.Minute}

// StoreError_I1: a stall of the server gives the cause timeout, and the limiter
// works again after the stall.
func TestStoreError_I1_Stall(t *testing.T) {
	vk := containers.Valkey(t, containers.WithValkeyImage(valkeyImage))
	user, password := vk.NewACLUser(t, "identity")
	c, err := valkeygo.NewClient(valkeygo.ClientOption{
		InitAddress: []string{vk.Address()}, Username: user, Password: string(password), DisableCache: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	l := NewRateLimiter(c, testKeys{}, time.Second)
	ctx := context.Background()
	if _, err := l.Allow(ctx, causeRule, "k"); err != nil {
		t.Fatal(err)
	}
	admin := vk.Admin(t)
	if err := admin.Do(ctx, admin.B().Arbitrary("CLIENT", "PAUSE").Args("3000", "ALL").Build()).Error(); err != nil {
		t.Fatal(err)
	}
	_, err = l.Allow(ctx, causeRule, "k")
	se := storeErr(t, err)
	if se.Cause != ratelimit.CauseTimeout || se.Elapsed < time.Second || se.Elapsed >= 3*time.Second {
		t.Fatalf("cause = %s, elapsed = %s, want timeout and 1 s to 3 s", se.Cause, se.Elapsed)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, err = l.Allow(ctx, causeRule, "k"); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the limiter does not work after the stall: %v", err)
		}
	}
}

// Issue51_I2: with a limit of 5 seconds, a stall of 3 seconds gives no error.
func TestIssue51_I2_LongLimitSurvivesStall(t *testing.T) {
	vk := containers.Valkey(t, containers.WithValkeyImage(valkeyImage))
	user, password := vk.NewACLUser(t, "identity")
	c, err := valkeygo.NewClient(valkeygo.ClientOption{
		InitAddress: []string{vk.Address()}, Username: user, Password: string(password), DisableCache: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	l := NewRateLimiter(c, testKeys{}, 5*time.Second)
	ctx := context.Background()
	if _, err := l.Allow(ctx, causeRule, "k"); err != nil {
		t.Fatal(err)
	}
	admin := vk.Admin(t)
	if err := admin.Do(ctx, admin.B().Arbitrary("CLIENT", "PAUSE").Args("3000", "ALL").Build()).Error(); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if _, err := l.Allow(ctx, causeRule, "k"); err != nil {
		t.Fatalf("Allow during a stall of 3 seconds: %v", err)
	}
	if elapsed := time.Since(start); elapsed <= 2*time.Second {
		t.Fatalf("elapsed = %s, want more than 2 s", elapsed)
	}
}

// Issue51_I3: with a limit of 5 seconds, the store puts and reads a request
// during a write stall of 3 seconds.
func TestIssue51_I3_StoreLongLimit(t *testing.T) {
	vk := containers.Valkey(t, containers.WithValkeyImage(valkeyImage))
	user, password := vk.NewACLUser(t, "identity")
	c, err := valkeygo.NewClient(valkeygo.ClientOption{
		InitAddress: []string{vk.Address()}, Username: user, Password: string(password), DisableCache: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	s := NewStore(c, testKeys{}, 5*time.Second)
	ctx := context.Background()
	admin := vk.Admin(t)
	if err := admin.Do(ctx, admin.B().Arbitrary("CLIENT", "PAUSE").Args("3000", "WRITE").Build()).Error(); err != nil {
		t.Fatal(err)
	}
	in := map[string]string{"id": "x"}
	if err := s.put(ctx, "identity:test:k", in, time.Minute); err != nil {
		t.Fatalf("put during a stall: %v", err)
	}
	var out map[string]string
	if err := s.read(ctx, "identity:test:k", false, &out); err != nil {
		t.Fatalf("read: %v", err)
	}
	if out["id"] != "x" {
		t.Fatalf("out = %v", out)
	}
}

// StoreError_I2: a stopped server gives the cause connection or timeout.
func TestStoreError_I2_Stopped(t *testing.T) {
	vk := containers.Valkey(t, containers.WithValkeyImage(valkeyImage))
	user, password := vk.NewACLUser(t, "identity")
	c, err := valkeygo.NewClient(valkeygo.ClientOption{
		InitAddress: []string{vk.Address()}, Username: user, Password: string(password), DisableCache: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	l := NewRateLimiter(c, testKeys{}, 0)
	ctx := context.Background()
	if _, err := l.Allow(ctx, causeRule, "k"); err != nil {
		t.Fatal(err)
	}
	if err := vk.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	_, err = l.Allow(ctx, causeRule, "k")
	se := storeErr(t, err)
	if (se.Cause != ratelimit.CauseConnection && se.Cause != ratelimit.CauseTimeout) || se.Elapsed > 3*time.Second {
		t.Fatalf("cause = %s, elapsed = %s", se.Cause, se.Elapsed)
	}
}

// StoreError_I3: an ACL that denies INCR gives the cause server.
func TestStoreError_I3_NoPermission(t *testing.T) {
	vk := containers.Valkey(t, containers.WithValkeyImage(valkeyImage))
	user, password := vk.NewACLUser(t, "identity")
	ctx := context.Background()
	admin := vk.Admin(t)
	if err := admin.Do(ctx, admin.B().Arbitrary("ACL", "SETUSER").Args(user, "-incr").Build()).Error(); err != nil {
		t.Fatal(err)
	}
	c, err := valkeygo.NewClient(valkeygo.ClientOption{
		InitAddress: []string{vk.Address()}, Username: user, Password: string(password), DisableCache: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	_, err = NewRateLimiter(c, testKeys{}, 0).Allow(ctx, causeRule, "k")
	if se := storeErr(t, err); se.Cause != ratelimit.CauseServer {
		t.Fatalf("cause = %s, err = %v", se.Cause, err)
	}
}
