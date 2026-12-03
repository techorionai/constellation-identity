//go:build integration

package services_test

import (
	"net/http"
	"testing"

	"github.com/techorionai/constellation-identity/resources/test/testserver"
)

// TestIssue37_I11_AdminAPIAssignUnchanged: the admin API UserRoles_assign gives
// the same response and the same audit entry as before the CLI. The entry has
// no origin detail.
func TestIssue37_I11_AdminAPIAssignUnchanged(t *testing.T) {
	observability()
	h := &harness{env: testserver.NewEnv(t), ledger: &secretLedger{}, masterKey: testserver.MasterKey(t)}
	f := newFixture(t, h)
	admin := f.adminToken(apiAdminScopes)
	adminUser := f.adminID()
	id := f.newUser(admin, "i37-i11@example.com", userPassword)

	resp, m := f.api(admin, http.MethodPut, "/v1/users/"+id+"/roles/demo:agent", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("assign: %d %v", resp.StatusCode, m)
	}
	if m["role"] != "demo:agent" || m["source"] != "api" {
		t.Fatalf("response = %v", m)
	}
	got := f.auditFor(1, "identity:user_role:assign", id)
	e := got[0]
	if e.Actor != adminUser || e.Data.Details["role"] != "demo:agent" {
		t.Fatalf("entry = %s", e.Raw)
	}
	if _, has := e.Data.Details["origin"]; has {
		t.Fatalf("the entry of the admin API must have no origin: %s", e.Raw)
	}
}
