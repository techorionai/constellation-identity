package services

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/techorionai/constellation-platform-go/clients/events"
	clientvk "github.com/techorionai/constellation-platform-go/clients/valkey"
	"github.com/techorionai/constellation-platform-go/eventtypes"
	"github.com/techorionai/constellation-platform-go/outbox"
	outboxpg "github.com/techorionai/constellation-platform-go/outbox/postgres"
	"github.com/techorionai/constellation-platform-go/retention"
	retentionpg "github.com/techorionai/constellation-platform-go/retention/postgres"
	streamsvk "github.com/techorionai/constellation-platform-go/streams/valkey"
	"github.com/techorionai/constellation-platform-go/transaction"

	"github.com/techorionai/constellation-identity/api/openapi"
	adapterjose "github.com/techorionai/constellation-identity/internal/adapters/jose"
	"github.com/techorionai/constellation-identity/internal/adapters/outboxevents"
	"github.com/techorionai/constellation-identity/internal/app/commands"
	"github.com/techorionai/constellation-identity/internal/config"
)

// loadEventTypes reads the embedded event type registration of the identity
// service and checks it. The check runs before any connection.
func loadEventTypes() (eventtypes.Registration, error) {
	reg, err := eventtypes.Load(openapi.Files, openapi.IdentityEventTypesPath)
	if err != nil {
		return eventtypes.Registration{}, fmt.Errorf("own event types: %w", err)
	}
	if reg.App != AuditApp {
		return eventtypes.Registration{}, fmt.Errorf("own event types: the app is %q, want %q", reg.App, AuditApp)
	}
	return reg, nil
}

// newEventWriter makes the writer of the event outbox. It writes the rows in
// the transaction of the caller. It does not make a transaction.
func newEventWriter(pool *pgxpool.Pool, reg eventtypes.Registration, tx transaction.Transactor, notify func()) (*outboxevents.Writer, error) {
	w, err := outboxpg.NewWriter(pool, outbox.Config{App: reg.App, Types: reg.Types()})
	if err != nil {
		return nil, fmt.Errorf("make the event writer: %w", err)
	}
	return outboxevents.New(w, tx, notify)
}

// newEventsRelay makes the relay that moves the rows of the event outbox to the
// Valkey stream events.stream:identity.
func newEventsRelay(pool *pgxpool.Pool, kv *clientvk.Client, log *slog.Logger) (*outbox.Relay, error) {
	relay, err := outbox.NewRelay(outboxpg.NewStore(pool), streamsvk.NewPublisher(kv.Raw, AuditApp),
		outbox.RelayOptions{Name: "events", Logger: log})
	if err != nil {
		return nil, fmt.Errorf("make the event relay: %w", err)
	}
	return relay, nil
}

// eventRetentionJobs returns the retention jobs of the event outbox table and of
// the event stream.
func eventRetentionJobs(pool *pgxpool.Pool, kv *clientvk.Client, outboxCfg, streamCfg retention.Config) ([]retention.Job, error) {
	purger, err := retentionpg.NewTablePurger(pool, retentionpg.TableSpec{Table: outboxpg.Table, TimeColumn: "published_at"})
	if err != nil {
		return nil, fmt.Errorf("make the event outbox purger: %w", err)
	}
	return []retention.Job{
		{Name: "outbox", Config: outboxCfg, DefaultPeriod: config.DefaultEventRetentionPeriod, Purger: purger},
		{Name: "event_stream", Config: streamCfg, DefaultPeriod: config.DefaultEventRetentionPeriod,
			Purger: streamsvk.NewTrimPurger(kv.Raw, AuditApp)},
	}, nil
}

// newEventTypePublisher makes the publisher that registers the event types with
// the events service. The token comes from the internal token source, which has
// one audience and one scope.
func (a *App) newEventTypePublisher(reg eventtypes.Registration, o options) (*eventtypes.Publisher, error) {
	src, err := commands.NewInternalTokenSource(commands.InternalTokenSourceDeps{
		Issuer: a.cfg.Issuer, Keys: a.cache, Signer: adapterjose.Signer{}, Tx: a.tx, Audit: a.audit, Log: a.log, Now: o.clock,
	})
	if err != nil {
		return nil, err
	}
	evc, err := events.New(a.cfg.Events, src, []string{commands.InternalTokenScope})
	if err != nil {
		return nil, fmt.Errorf("events client: %w", err)
	}
	return eventtypes.NewPublisher(events.NewEventTypeRegistry(evc), reg, eventtypes.WithLogger(a.log)), nil
}

// runEventTypePublisher registers the event types in the background. The
// readiness of the service does not wait for it. A registration that the events
// service rejects gives one error log record with the error code. The service
// does not send the registration again and stays ready. The revoke paths still
// write their events to the outbox.
func (a *App) runEventTypePublisher(ctx context.Context, p *eventtypes.Publisher) {
	pubCtx, stop := context.WithCancel(context.WithoutCancel(ctx))
	a.stopPublisher = stop
	a.publisherWG.Add(1)
	go func() {
		defer a.publisherWG.Done()
		err := p.Run(pubCtx)
		if err == nil || errors.Is(err, context.Canceled) {
			return
		}
		a.log.Error("the own event types are not registered. The events of identity are not accepted until an operator fixes the cause and restarts identity",
			"event", "identity.event_types.not_registered", "error_code", eventTypeErrorCode(err))
	}()
}

// eventTypeErrorCode returns a stable code for the error of the registration.
// It never has a token or a response body.
func eventTypeErrorCode(err error) string {
	var invalid *eventtypes.InvalidError
	switch {
	case errors.As(err, &invalid):
		if invalid.Code != "" {
			return invalid.Code
		}
		return "invalid_registration"
	case errors.Is(err, eventtypes.ErrRejected):
		return "registration_rejected"
	case errors.Is(err, eventtypes.ErrDenied):
		return "registration_denied"
	default:
		return "registration_failed"
	}
}
