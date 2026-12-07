package valkey

import (
	"testing"
	"time"

	"github.com/techorionai/constellation-identity/internal/config"
)

// U4: a value of zero or less gives the default.
func TestIssue51_U4_CallLimit(t *testing.T) {
	for in, want := range map[time.Duration]time.Duration{0: DefaultCallTimeout, -time.Second: DefaultCallTimeout, 3 * time.Second: 3 * time.Second} {
		if got := callLimit(in); got != want {
			t.Errorf("callLimit(%s) = %s, want %s", in, got, want)
		}
	}
}

// U5: the two default constants have the same value.
func TestIssue51_U5_DefaultsEqual(t *testing.T) {
	if config.DefaultValkeyCallTimeout != DefaultCallTimeout {
		t.Fatalf("config %s, adapter %s", config.DefaultValkeyCallTimeout, DefaultCallTimeout)
	}
}
