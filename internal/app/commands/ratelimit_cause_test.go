package commands_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"testing"
	"time"

	"go.opentelemetry.io/otel"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	"github.com/techorionai/constellation-identity/internal/app/commands"
	apperrors "github.com/techorionai/constellation-identity/internal/common/errors"
	"github.com/techorionai/constellation-identity/internal/config"
	"github.com/techorionai/constellation-identity/internal/ports/ratelimit"
)

type errLimiter struct{ err error }

func (l errLimiter) Allow(context.Context, ratelimit.Rule, string) (ratelimit.Decision, error) {
	return ratelimit.Decision{}, l.err
}

type causeEnv struct {
	rl      *commands.RateLimits
	logs    *bytes.Buffer
	collect func() (map[string]int64, map[string]string)
}

func newCauseEnv(t *testing.T, err error) *causeEnv {
	t.Helper()
	reader := sdkmetric.NewManualReader()
	old := otel.GetMeterProvider()
	otel.SetMeterProvider(sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)))
	t.Cleanup(func() { otel.SetMeterProvider(old) })
	buf := &bytes.Buffer{}
	rl, e := commands.NewRateLimits(commands.RateLimitsDeps{
		Limiter: errLimiter{err: err}, Rules: config.DefaultRateRules(), Log: slog.New(slog.NewJSONHandler(buf, nil)),
	})
	if e != nil {
		t.Fatal(e)
	}
	return &causeEnv{rl: rl, logs: buf, collect: func() (map[string]int64, map[string]string) {
		var rm metricdata.ResourceMetrics
		if e := reader.Collect(context.Background(), &rm); e != nil {
			t.Fatal(e)
		}
		counts, causes := map[string]int64{}, map[string]string{}
		for _, sm := range rm.ScopeMetrics {
			for _, m := range sm.Metrics {
				if m.Name != "identity.rate_limit.decisions" {
					continue
				}
				for _, dp := range m.Data.(metricdata.Sum[int64]).DataPoints {
					o, _ := dp.Attributes.Value("outcome")
					c, _ := dp.Attributes.Value("cause")
					counts[o.AsString()] += dp.Value
					causes[o.AsString()] = c.AsString()
				}
			}
		}
		return counts, causes
	}}
}

func (e *causeEnv) record(t *testing.T) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(e.logs.Bytes()), &m); err != nil {
		t.Fatalf("log = %q: %v", e.logs.String(), err)
	}
	return m
}

var timeoutErr = &ratelimit.StoreError{
	Cause: ratelimit.CauseTimeout, Elapsed: 2 * time.Second, Err: context.DeadlineExceeded,
}

// U3: a fail closed bucket logs the cause and the elapsed time, and has no key.
func TestU3_StoreErrorFailClosed(t *testing.T) {
	e := newCauseEnv(t, timeoutErr)
	err := e.rl.Check(context.Background(), ratelimit.BucketOAuthPublic, "secret-key")
	if !errors.Is(err, apperrors.ErrRateLimiterUnavailable) {
		t.Fatalf("err = %v", err)
	}
	r := e.record(t)
	if r["msg"] != "identity.rate_limit.unavailable" || r["bucket"] != ratelimit.BucketOAuthPublic ||
		r["fail_open"] != false || r["cause"] != "timeout" || r["elapsed_ms"] != float64(2000) || r["error"] == nil {
		t.Fatalf("record = %v", r)
	}
	if bytes.Contains(e.logs.Bytes(), []byte("secret-key")) {
		t.Fatal("the record has the key")
	}
	counts, causes := e.collect()
	if counts[commands.RateOutcomeError] != 1 || causes[commands.RateOutcomeError] != "timeout" {
		t.Fatalf("counts = %v, causes = %v", counts, causes)
	}
}

// U4: a fail open bucket gives no error and counts the cause.
func TestU4_StoreErrorFailOpen(t *testing.T) {
	e := newCauseEnv(t, timeoutErr)
	if err := e.rl.CheckOpen(context.Background(), ratelimit.BucketPublicMeta, "k"); err != nil {
		t.Fatal(err)
	}
	r := e.record(t)
	if r["fail_open"] != true || r["cause"] != "timeout" {
		t.Fatalf("record = %v", r)
	}
	counts, causes := e.collect()
	if counts[commands.RateOutcomeFailOpen] != 1 || causes[commands.RateOutcomeFailOpen] != "timeout" {
		t.Fatalf("counts = %v, causes = %v", counts, causes)
	}
}

// U5: an error that is not a StoreError has the cause unknown and no elapsed time.
func TestU5_PlainError(t *testing.T) {
	e := newCauseEnv(t, errors.New("boom"))
	if err := e.rl.Check(context.Background(), ratelimit.BucketOAuthPublic, "k"); !errors.Is(err, apperrors.ErrRateLimiterUnavailable) {
		t.Fatalf("err = %v", err)
	}
	r := e.record(t)
	if _, has := r["elapsed_ms"]; has || r["cause"] != "unknown" {
		t.Fatalf("record = %v", r)
	}
	_, causes := e.collect()
	if causes[commands.RateOutcomeError] != "unknown" {
		t.Fatalf("causes = %v", causes)
	}
}
