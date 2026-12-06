package config_test

import (
	"strings"
	"testing"
	"time"

	"github.com/techorionai/constellation-identity/internal/config"
)

func emailEnv(t *testing.T) {
	t.Helper()
	baseEnv(t)
	t.Setenv("IDENTITY_EMAIL__URL", "https://email.example.com")
	t.Setenv("IDENTITY_EMAIL__FROM", "identity@example.com")
}

// Issue43_U14: each bad value of the email settings gives an error that names
// the variable.
func TestIssue43_U14_ValidateEmail(t *testing.T) {
	tests := []struct {
		name string
		set  map[string]string
		want string
	}{
		{"no URL", map[string]string{"IDENTITY_EMAIL__URL": ""}, "IDENTITY_EMAIL__URL is required"},
		{"http with no flag", map[string]string{"IDENTITY_EMAIL__URL": "http://email:8080"}, "IDENTITY_EMAIL__ALLOW_INSECURE_HTTP"},
		{"not a URL", map[string]string{"IDENTITY_EMAIL__URL": "ftp://x"}, "IDENTITY_EMAIL__URL is not a valid"},
		{"timeout", map[string]string{"IDENTITY_EMAIL__TIMEOUT": "0s"}, "IDENTITY_EMAIL__TIMEOUT"},
		{"no FROM", map[string]string{"IDENTITY_EMAIL__FROM": ""}, "IDENTITY_EMAIL__FROM is required"},
		{"bad FROM", map[string]string{"IDENTITY_EMAIL__FROM": "not an address"}, "IDENTITY_EMAIL__FROM is not a valid"},
		{"long FROM_NAME", map[string]string{"IDENTITY_EMAIL__FROM_NAME": strings.Repeat("a", 101)}, "IDENTITY_EMAIL__FROM_NAME has more than 100"},
		{"control FROM_NAME", map[string]string{"IDENTITY_EMAIL__FROM_NAME": "a\tb"}, "IDENTITY_EMAIL__FROM_NAME has a control"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			emailEnv(t)
			for k, v := range tt.set {
				t.Setenv(k, v)
			}
			cfg, err := config.Load()
			if err != nil {
				t.Fatalf("Load = %v", err)
			}
			err = cfg.ValidateEmail()
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("ValidateEmail = %v, want %q", err, tt.want)
			}
		})
	}
	t.Run("good values", func(t *testing.T) {
		emailEnv(t)
		t.Setenv("IDENTITY_EMAIL__FROM_NAME", strings.Repeat("a", 100))
		cfg, err := config.Load()
		if err != nil {
			t.Fatal(err)
		}
		if err := cfg.ValidateEmail(); err != nil {
			t.Fatalf("ValidateEmail = %v", err)
		}
		if cfg.Email.Timeout != 10*time.Second || cfg.Email.AllowInsecureHTTP {
			t.Fatalf("email = %+v", cfg.Email)
		}
	})
	t.Run("http with the flag", func(t *testing.T) {
		emailEnv(t)
		t.Setenv("IDENTITY_EMAIL__URL", "http://email:8080")
		t.Setenv("IDENTITY_EMAIL__ALLOW_INSECURE_HTTP", "true")
		cfg, err := config.Load()
		if err != nil {
			t.Fatal(err)
		}
		if err := cfg.ValidateEmail(); err != nil {
			t.Fatalf("ValidateEmail = %v", err)
		}
	})
}

// Issue43_U15: Load needs no email variable.
func TestIssue43_U15_LoadWithoutEmail(t *testing.T) {
	baseEnv(t)
	if _, err := config.Load(); err != nil {
		t.Fatalf("Load = %v", err)
	}
}
