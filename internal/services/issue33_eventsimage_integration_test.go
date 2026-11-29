//go:build integration

package services_test

import (
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/techorionai/constellation-platform-go/auth/clientcred"

	"github.com/techorionai/constellation-identity/resources/test/testserver"
)

// I7 and I8 with the real events image. Identity starts first and gives the
// events container its URL, because the events service needs identity at its
// start. The events service is not available when identity starts, so identity
// must be ready at once (I8). Then the events container starts and publishes its
// manifest to identity. The registration of identity then reaches the real
// events service, which checks the token and the body (I7). The image is
// testserver.EventsImage, with the index digest testserver.EventsImageDigest.
func TestIssue33EventsImageIntegration(t *testing.T) {
	observability()
	h := &harness{env: testserver.NewEnv(t), ledger: &secretLedger{}, masterKey: testserver.MasterKey(t)}
	eventsClient := testserver.NewServiceClient(t, "events", "events")
	reader := testserver.NewServiceClient(t, "reader", "reader", "events:reader")
	apiPort := testserver.EventsHostPort(t)
	a := h.start(t,
		testserver.WithClients(t, eventsClient, reader),
		testserver.WithEventsURL("http://127.0.0.1:"+strconv.Itoa(apiPort)))

	// I8: identity is ready while the events service is not available.
	resp, err := http.Get(a.AdminURL + "/readyz") //nolint:noctx // A test.
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("readyz with the events service down: %d", resp.StatusCode)
	}

	// The events service starts. It publishes its manifest to identity.
	ev := a.StartEventsImage(t, apiPort, eventsClient)

	// I7: the catalog of the real events service has the type of identity.
	src := a.TokenSource(t, reader)
	deadline := time.Now().Add(90 * time.Second)
	var types []string
	for time.Now().Before(deadline) {
		types = catalogTypes(t, src, ev.URL, "identity")
		if slices.Contains(types, revokedType) {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if !slices.Contains(types, revokedType) {
		t.Fatalf("catalog types of identity = %v, want %s", types, revokedType)
	}

	// One audit entry of the internal token exists for each token that identity
	// made, with the grant internal and no token text.
	entries := a.audit.Wait(t, 1, func(r testserver.AuditRecord) bool {
		return r.Data.Action == "identity:token:issue" && r.Data.Details["grant"] == "internal"
	})
	if len(entries) == 0 {
		t.Fatal("no audit entry of the internal token")
	}
}

// catalogTypes reads the event types of an app from the catalog of the events
// service. It returns nil if the call does not succeed yet.
func catalogTypes(t *testing.T, src *clientcred.Source, base, app string) []string {
	t.Helper()
	token, err := src.Token(ctx, "events", "events:catalog:read")
	if err != nil {
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/v1/event-types?app="+app, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return nil
	}
	var list struct {
		Items []struct {
			Type string `json:"type"`
		} `json:"items"`
	}
	if err := json.Unmarshal(body, &list); err != nil {
		t.Fatalf("catalog body %s: %v", body, err)
	}
	var out []string
	for _, it := range list.Items {
		out = append(out, it.Type)
	}
	return out
}
