// Package invitemail is the port of the invite email. The identity service
// sends the invite link to the invited user with it.
package invitemail

import (
	"context"
	"errors"
	"time"
)

// Errors of a send. An adapter wraps them with the cause. The text of an error
// never has the invite link.
var (
	// ErrSenderNotAllowed means no sender rule of the app identity allows the
	// from address.
	ErrSenderNotAllowed = errors.New("sender not allowed")
	// ErrSuppressed means the recipient is on the suppression list, so the
	// service sent nothing.
	ErrSuppressed = errors.New("the recipient is suppressed")
	// ErrUnavailable means the service is not available or did not answer. A
	// new send can work.
	ErrUnavailable = errors.New("the email service is not available")
	// ErrRejected means the service refused the request. The same request gives
	// the same result.
	ErrRejected = errors.New("the email service rejected the request")
)

// Invite is the data of one invite email. Link is a secret.
type Invite struct {
	// To is the normalized address of the invited user.
	To string
	// Name is the name of the invited user.
	Name string
	// Link is the invite link. It has the token.
	Link string
	// ExpiresAt is the time at which the link stops to work.
	ExpiresAt time.Time
	// InviteID names the invite. A repeat of the same send gives the same ID, and
	// the email service sends only one email.
	InviteID string
}

// Mailer sends the invite email.
type Mailer interface {
	// Send sends the email. It returns an error that wraps one of the errors of
	// this package.
	Send(ctx context.Context, in Invite) error
}
