package services

import (
	"errors"
	"fmt"
	"testing"

	"github.com/techorionai/constellation-platform-go/eventtypes"
)

// Issue33_U1: the embedded registration file has the type
// identity.api_token.revoked, and it passes the checks of eventtypes.
func TestIssue33_U1_EmbeddedRegistration(t *testing.T) {
	reg, err := loadEventTypes()
	if err != nil {
		t.Fatal(err)
	}
	if reg.App != "identity" || reg.Source != "/identity" {
		t.Fatalf("registration = %s %s", reg.App, reg.Source)
	}
	types := reg.Types()
	if len(types) != 1 || types[0] != "identity.api_token.revoked" {
		t.Fatalf("types = %v", types)
	}
	if err := reg.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestEventTypeErrorCode(t *testing.T) {
	tests := []struct {
		err  error
		want string
	}{
		{&eventtypes.InvalidError{Code: "invalid_data_schema"}, "invalid_data_schema"},
		{&eventtypes.InvalidError{}, "invalid_registration"},
		{fmt.Errorf("x: %w", eventtypes.ErrRejected), "registration_rejected"},
		{fmt.Errorf("x: %w", eventtypes.ErrDenied), "registration_denied"},
		{errors.New("other"), "registration_failed"},
	}
	for _, tt := range tests {
		if got := eventTypeErrorCode(tt.err); got != tt.want {
			t.Errorf("%v: code = %q, want %q", tt.err, got, tt.want)
		}
	}
}
