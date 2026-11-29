package testserver

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	valkeygo "github.com/valkey-io/valkey-go"
)

// EventsStreamKey is the Valkey key of the event stream of the identity service.
const EventsStreamKey = "events.stream:identity"

// StreamEvent is one CloudEvent of the event stream. Data is the data object.
type StreamEvent struct {
	ID        string         `json:"id"`
	Source    string         `json:"source"`
	Type      string         `json:"type"`
	Subject   string         `json:"subject"`
	Actor     string         `json:"actor"`
	ActorType string         `json:"actortype"`
	Data      map[string]any `json:"data"`
	// Raw is the entry as the relay wrote it.
	Raw string `json:"-"`
}

// EventsReader reads events.stream:identity with the admin user of Valkey.
type EventsReader struct{ c valkeygo.Client }

// NewEventsReader makes a reader. The Valkey client closes at the end of the test.
func (e *Env) NewEventsReader(t testing.TB) *EventsReader {
	t.Helper()
	return &EventsReader{c: e.VK.Admin(t)}
}

// All returns all events of the stream, oldest first.
func (r *EventsReader) All(t testing.TB) []StreamEvent {
	t.Helper()
	entries, err := r.c.Do(context.Background(), r.c.B().Xrange().Key(EventsStreamKey).Start("-").End("+").Build()).AsXRange()
	if err != nil {
		// A stream that does not exist gives an empty list.
		if valkeygo.IsValkeyNil(err) {
			return nil
		}
		t.Fatalf("testserver: read the event stream: %v", err)
	}
	var out []StreamEvent
	for _, e := range entries {
		for _, v := range e.FieldValues {
			var ev StreamEvent
			if err := json.Unmarshal([]byte(v), &ev); err != nil {
				continue
			}
			ev.Raw = v
			out = append(out, ev)
		}
	}
	return out
}

// OfType returns the events of the type.
func (r *EventsReader) OfType(t testing.TB, typ string) []StreamEvent {
	t.Helper()
	var out []StreamEvent
	for _, ev := range r.All(t) {
		if ev.Type == typ {
			out = append(out, ev)
		}
	}
	return out
}

// Wait waits for up to 10 seconds until n events of the type exist. It returns
// the events. It fails the test on a time out.
func (r *EventsReader) Wait(t testing.TB, typ string, n int) []StreamEvent {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		got := r.OfType(t, typ)
		if len(got) >= n {
			return got
		}
		if time.Now().After(deadline) {
			t.Fatalf("testserver: want %d events of type %s, got %d", n, typ, len(got))
		}
		time.Sleep(25 * time.Millisecond)
	}
}

// WaitEventsRelayed waits for up to 10 seconds until the relay of the server
// moved all rows of the event outbox to the event stream.
func (s *Server) WaitEventsRelayed(t testing.TB) {
	t.Helper()
	pool := s.Pool(t)
	deadline := time.Now().Add(10 * time.Second)
	for {
		var n int
		if err := pool.QueryRow(context.Background(), `SELECT count(*) FROM platform_outbox WHERE published_at IS NULL`).Scan(&n); err != nil {
			t.Fatalf("testserver: count the unpublished event rows: %v", err)
		}
		if n == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("testserver: %d event rows are not published", n)
		}
		time.Sleep(25 * time.Millisecond)
	}
}
