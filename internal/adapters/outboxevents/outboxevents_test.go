package outboxevents_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/techorionai/constellation-platform-go/auth"
	"github.com/techorionai/constellation-platform-go/outbox"
	"github.com/techorionai/constellation-platform-go/transaction"

	"github.com/techorionai/constellation-identity/api/openapi"
	"github.com/techorionai/constellation-identity/internal/adapters/outboxevents"
	"github.com/techorionai/constellation-identity/internal/domain"
)

// The file testdata/identity-events.json is the file test/examples/identity-events.json
// of constellation-contracts at the tag v0.15.0.

const (
	tokenID = "0192f4c0-7b1a-7c3e-9a55-3f2d1c0b9a88" //nolint:gosec // A test ID, not a credential.
	userID  = "0192f4c0-7b1a-7c3e-9a55-3f2d1c0b9a89"
)

var allReasons = []string{
	domain.RevokeReasonUser, domain.RevokeReasonAdmin, domain.RevokeReasonUserDisabled,
	domain.RevokeReasonLoginMethodRemoved, domain.RevokeReasonIdentityLinkGone,
}

// captureInserter keeps the rows that the outbox writer makes.
type captureInserter struct{ rows []outbox.Row }

func (*captureInserter) InTransaction(context.Context) bool { return true }
func (c *captureInserter) Insert(_ context.Context, rows []outbox.Row) error {
	c.rows = append(c.rows, rows...)
	return nil
}

type fakeTx struct{ after []func(context.Context) }

func (fakeTx) WithinTx(ctx context.Context, fn func(context.Context) error, _ ...transaction.Option) error {
	return fn(ctx)
}
func (f *fakeTx) AfterCommit(_ context.Context, fn func(context.Context)) {
	f.after = append(f.after, fn)
}

func newWriter(t *testing.T, ins *captureInserter, notify func()) (*outboxevents.Writer, *fakeTx) {
	t.Helper()
	reg, err := loadRegistration()
	if err != nil {
		t.Fatal(err)
	}
	ow, err := outbox.New(outbox.Config{App: reg, Types: []string{outboxevents.TypeAPITokenRevoked}}, ins)
	if err != nil {
		t.Fatal(err)
	}
	tx := &fakeTx{}
	w, err := outboxevents.New(ow, tx, notify)
	if err != nil {
		t.Fatal(err)
	}
	return w, tx
}

func loadRegistration() (string, error) {
	raw, err := openapi.Files.ReadFile(openapi.IdentityEventTypesPath)
	if err != nil {
		return "", err
	}
	var f struct {
		App string `json:"app"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		return "", err
	}
	return f.App, nil
}

func dataSchema(t *testing.T) *jsonschema.Schema {
	t.Helper()
	raw, err := openapi.Files.ReadFile(openapi.IdentityEventTypesPath)
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		EventTypes []struct {
			Type       string          `json:"type"`
			DataSchema json.RawMessage `json:"dataSchema"`
		} `json:"eventTypes"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(f.EventTypes[0].DataSchema))
	if err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	c.AssertFormat()
	if err := c.AddResource("data.json", doc); err != nil {
		t.Fatal(err)
	}
	s, err := c.Compile("data.json")
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// Issue33_U2: the event of each reason has the type, the source, the subject, and
// the data of the contract. The data is valid against the dataSchema of the
// registration. The full event agrees with ApiTokenRevokedEvent of the contract
// example, for the envelope, the subject form, and the actor fields.
func TestIssue33_U2_EventShape(t *testing.T) {
	raw, err := os.ReadFile("testdata/identity-events.json")
	if err != nil {
		t.Fatal(err)
	}
	var examples struct {
		Event map[string]any `json:"ApiTokenRevokedEvent"`
		Data  struct {
			Valid   []map[string]any `json:"valid"`
			Invalid []struct {
				Rule  string         `json:"rule"`
				Value map[string]any `json:"value"`
			} `json:"invalid"`
		} `json:"ApiTokenRevokedData"`
	}
	if err := json.Unmarshal(raw, &examples); err != nil {
		t.Fatal(err)
	}
	schema := dataSchema(t)
	// The schema accepts the valid examples and refuses the invalid ones.
	for _, v := range examples.Data.Valid {
		if err := schema.Validate(v); err != nil {
			t.Errorf("valid example %v: %v", v, err)
		}
	}
	for _, inv := range examples.Data.Invalid {
		if err := schema.Validate(inv.Value); err == nil {
			t.Errorf("invalid example %q passed the schema", inv.Rule)
		}
	}

	for _, reason := range allReasons {
		ins := &captureInserter{}
		w, _ := newWriter(t, ins, nil)
		ctx := auth.ContextWithPrincipal(context.Background(), auth.Principal{ID: userID, Type: auth.PrincipalUser})
		if err := w.Revoked(ctx, reason, domain.RevokedAPIToken{ID: tokenID, UserID: userID}); err != nil {
			t.Fatalf("%s: %v", reason, err)
		}
		if len(ins.rows) != 1 {
			t.Fatalf("%s: rows = %d", reason, len(ins.rows))
		}
		var ev map[string]any
		if err := json.Unmarshal(ins.rows[0].Payload, &ev); err != nil {
			t.Fatal(err)
		}
		for _, k := range []string{"specversion", "source", "type", "subject", "datacontenttype", "actor", "actortype"} {
			if ev[k] != examples.Event[k] {
				t.Errorf("%s: %s = %v, contract example has %v", reason, k, ev[k], examples.Event[k])
			}
		}
		data, _ := ev["data"].(map[string]any)
		if data["tokenId"] != tokenID || data["userId"] != userID || data["reason"] != reason || len(data) != 3 {
			t.Errorf("%s: data = %v", reason, data)
		}
		if err := schema.Validate(data); err != nil {
			t.Errorf("%s: data is not valid against the dataSchema: %v", reason, err)
		}
		if strings.Contains(string(ins.rows[0].Payload), "cpat_") {
			t.Errorf("%s: the event has a token value", reason)
		}
	}
}

// Issue33_U2b: the actor is the identity service when the context has no
// principal (the subcommand reset-mfa). An unknown reason writes no row. A call
// with no token writes no row and no wake.
func TestIssue33_U2b_ActorAndReason(t *testing.T) {
	ins := &captureInserter{}
	w, tx := newWriter(t, ins, func() {})
	if err := w.Revoked(context.Background(), domain.RevokeReasonLoginMethodRemoved, domain.RevokedAPIToken{ID: tokenID, UserID: userID}); err != nil {
		t.Fatal(err)
	}
	var ev map[string]any
	_ = json.Unmarshal(ins.rows[0].Payload, &ev)
	if ev["actor"] != "identity" || ev["actortype"] != "service" {
		t.Fatalf("actor = %v, %v", ev["actor"], ev["actortype"])
	}
	if len(tx.after) != 1 {
		t.Fatalf("after commit hooks = %d, want 1", len(tx.after))
	}
	before := len(ins.rows)
	if err := w.Revoked(context.Background(), "expired", domain.RevokedAPIToken{ID: tokenID, UserID: userID}); err == nil {
		t.Fatal("an unknown reason gave no error")
	}
	if err := w.Revoked(context.Background(), domain.RevokeReasonUser); err != nil {
		t.Fatal(err)
	}
	if len(ins.rows) != before || len(tx.after) != 1 {
		t.Fatalf("rows = %d, hooks = %d", len(ins.rows), len(tx.after))
	}
	if _, err := outboxevents.New(nil, tx, nil); err == nil {
		t.Fatal("a nil writer gave no error")
	}
}
