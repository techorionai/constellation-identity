package config_test

import (
	"strings"
	"testing"
	"time"

	"github.com/techorionai/constellation-identity/internal/config"
)

const callTimeoutVar = "IDENTITY_VALKEY_CALL_TIMEOUT"

// U1: the default is 5 seconds.
func TestIssue51_U1_ValkeyCallTimeoutDefault(t *testing.T) {
	baseEnv(t)
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ValkeyCallTimeout != config.DefaultValkeyCallTimeout || config.DefaultValkeyCallTimeout != 5*time.Second {
		t.Fatalf("timeout = %s", cfg.ValkeyCallTimeout)
	}
}

// U2: values in the range are accepted.
func TestIssue51_U2_ValkeyCallTimeoutRange(t *testing.T) {
	for value, want := range map[string]time.Duration{"3s": 3 * time.Second, "500ms": 500 * time.Millisecond, "8s": 8 * time.Second} {
		t.Run(value, func(t *testing.T) {
			baseEnv(t)
			t.Setenv(callTimeoutVar, value)
			cfg, err := config.Load()
			if err != nil {
				t.Fatal(err)
			}
			if cfg.ValkeyCallTimeout != want {
				t.Fatalf("timeout = %s, want %s", cfg.ValkeyCallTimeout, want)
			}
		})
	}
}

// U3: values out of the range, and a value that is not a duration, give an
// error that names the variable.
func TestIssue51_U3_ValkeyCallTimeoutBad(t *testing.T) {
	for _, value := range []string{"0s", "499ms", "9s", "abc"} {
		t.Run(value, func(t *testing.T) {
			baseEnv(t)
			t.Setenv(callTimeoutVar, value)
			_, err := config.Load()
			if err == nil || !strings.Contains(err.Error(), callTimeoutVar) {
				t.Fatalf("err = %v, want an error that names %s", err, callTimeoutVar)
			}
		})
	}
}
