package config_test

import (
	"strings"
	"testing"
	"time"

	"github.com/techorionai/constellation-identity/internal/config"
	"github.com/techorionai/constellation-identity/internal/domain"
)

// Issue33_U5: the settings of the events client and of the retention jobs of the
// event outbox and the event stream.
func TestIssue33_U5_EventsConfig(t *testing.T) {
	t.Run("defaults", func(t *testing.T) {
		baseEnv(t)
		cfg, err := config.Load()
		if err != nil {
			t.Fatal(err)
		}
		if cfg.Events.URL != "https://events.example.com" || cfg.Events.Timeout != 10*time.Second || cfg.Events.AllowInsecureHTTP {
			t.Fatalf("events = %+v", cfg.Events)
		}
		if cfg.Retention.Outbox.BatchSize < 1 || cfg.Retention.EventStream.BatchSize < 1 {
			t.Fatalf("retention = %+v %+v", cfg.Retention.Outbox, cfg.Retention.EventStream)
		}
		if config.DefaultEventRetentionPeriod != 72*time.Hour {
			t.Fatalf("default period = %s", config.DefaultEventRetentionPeriod)
		}
	})
	tests := []struct {
		name  string
		set   map[string]string
		unset string
		want  string
	}{
		{"missing URL", nil, "IDENTITY_EVENTS__URL", "IDENTITY_EVENTS__URL"},
		{"http URL", map[string]string{"IDENTITY_EVENTS__URL": "http://events:8080"}, "", "IDENTITY_EVENTS__ALLOW_INSECURE_HTTP"},
		{"not a URL", map[string]string{"IDENTITY_EVENTS__URL": "ftp://x"}, "", "IDENTITY_EVENTS__URL"},
		{"timeout", map[string]string{"IDENTITY_EVENTS__TIMEOUT": "0s"}, "", "IDENTITY_EVENTS__TIMEOUT"},
		{"outbox batch", map[string]string{"IDENTITY_RETENTION__OUTBOX__BATCH_SIZE": "0"}, "", "RETENTION__OUTBOX__"},
		{"outbox interval", map[string]string{"IDENTITY_RETENTION__OUTBOX__INTERVAL": "59s"}, "", "RETENTION__OUTBOX__"},
		{"event stream batch", map[string]string{"IDENTITY_RETENTION__EVENT_STREAM__BATCH_SIZE": "0"}, "", "RETENTION__EVENT_STREAM__"},
		{"event stream period", map[string]string{"IDENTITY_RETENTION__EVENT_STREAM__PERIOD": "-1h"}, "", "RETENTION__EVENT_STREAM__"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			baseEnv(t)
			for k, v := range tt.set {
				t.Setenv(k, v)
			}
			if tt.unset != "" {
				t.Setenv(tt.unset, "")
			}
			if _, err := config.Load(); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %v, want it to name %s", err, tt.want)
			}
		})
	}
	t.Run("http with the flag", func(t *testing.T) {
		baseEnv(t)
		t.Setenv("IDENTITY_EVENTS__URL", "http://events:8080")
		t.Setenv("IDENTITY_EVENTS__ALLOW_INSECURE_HTTP", "true")
		if _, err := config.Load(); err != nil {
			t.Fatal(err)
		}
	})
}

// Issue33_U7: the client ID identity is reserved.
func TestIssue33_U7_ReservedClientID(t *testing.T) {
	if !domain.IsReservedClientID("identity") || domain.IsReservedClientID("helpdesk") || domain.IsReservedClientID("cl_0123456789abcdef") {
		t.Fatal("IsReservedClientID gives a wrong result")
	}
	j := testJWK(t)
	for _, typ := range []string{"", "service"} {
		_, err := config.ParseClientsFile([]byte("clients:\n" + clientYAML("identity", "helpdesk", typ, keyYAML("k", jwkYAML(j, "")))))
		if err == nil || !strings.Contains(err.Error(), `client "identity"`) || !strings.Contains(err.Error(), "field id") ||
			strings.Count(err.Error(), "\n") != 0 {
			t.Fatalf("type %q: err = %v", typ, err)
		}
	}
}
