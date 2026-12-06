// Package emailservice is the adapter of the invite email. It sends the email
// with the email service, through the client of platform-go.
package emailservice

import (
	"context"
	"errors"
	"fmt"
	"html"
	"net/url"
	"strings"
	"time"

	"github.com/techorionai/constellation-platform-go/clients/email"

	"github.com/techorionai/constellation-identity/internal/ports/invitemail"
)

// Sender is the part of the email client that sends a message.
type Sender interface {
	MessagesSendWithResponse(ctx context.Context, params *email.MessagesSendParams, body email.MessagesSendJSONRequestBody,
		reqEditors ...email.RequestEditorFn) (*email.MessagesSendResponse, error)
}

// Config is the sender data of the adapter.
type Config struct {
	// From is the address of the sender. A sender rule of the app identity must
	// allow it.
	From string
	// FromName is the display name of the sender. It can be empty.
	FromName string
	// Issuer is the issuer URL of the identity service. Its host is in the
	// subject.
	Issuer string
}

// Adapter implements invitemail.Mailer.
type Adapter struct {
	send Sender
	cfg  Config
	host string
}

var _ invitemail.Mailer = (*Adapter)(nil)

// New makes the adapter.
func New(send Sender, cfg Config) *Adapter {
	host := cfg.Issuer
	if u, err := url.Parse(cfg.Issuer); err == nil && u.Host != "" {
		host = u.Host
	}
	return &Adapter{send: send, cfg: cfg, host: host}
}

// Subject returns the subject of the invite email. It has no link.
func (a *Adapter) subject() string { return "You are invited to " + a.host }

// content makes the text and the HTML body. The HTML escapes the name and the
// link.
func (a *Adapter) content(in invitemail.Invite) (text, htmlBody string) {
	expires := in.ExpiresAt.UTC().Format(time.RFC1123)
	text = fmt.Sprintf("Hello %s,\n\nYou are invited to %s. Open this link to set your password:\n\n%s\n\n"+
		"The link works until %s.\n\nIf you did not expect this email, ignore it.\n", in.Name, a.host, in.Link, expires)
	htmlBody = fmt.Sprintf("<p>Hello %s,</p>\n<p>You are invited to %s. Open this link to set your password:</p>\n"+
		"<p><a href=\"%s\">%s</a></p>\n<p>The link works until %s.</p>\n<p>If you did not expect this email, ignore it.</p>\n",
		html.EscapeString(in.Name), html.EscapeString(a.host), html.EscapeString(in.Link), html.EscapeString(in.Link), html.EscapeString(expires))
	return text, htmlBody
}

// Send sends the invite email. The Idempotency-Key is the invite ID. The status
// suppressed in the answer gives invitemail.ErrSuppressed.
func (a *Adapter) Send(ctx context.Context, in invitemail.Invite) error {
	text, htmlBody := a.content(in)
	req := email.ContentSendRequest{
		From:    a.cfg.From,
		To:      []email.EmailAddress{in.To},
		Content: email.MessageContent{Subject: a.subject(), Text: text, Html: &htmlBody},
	}
	if a.cfg.FromName != "" {
		name := a.cfg.FromName
		req.FromName = &name
	}
	var body email.SendMessageRequest
	if err := body.FromContentSendRequest(req); err != nil {
		return fmt.Errorf("%w: the request is not valid", invitemail.ErrRejected)
	}
	key := in.InviteID
	resp, err := a.send.MessagesSendWithResponse(ctx, &email.MessagesSendParams{IdempotencyKey: &key}, body)
	if err != nil {
		return mapError(email.RequestError(err))
	}
	if err := email.ResponseError(resp.HTTPResponse, resp.Body); err != nil {
		return mapError(err)
	}
	if resp.JSON202 == nil {
		return fmt.Errorf("%w: the answer has no message", invitemail.ErrUnavailable)
	}
	if resp.JSON202.Status == email.MessageStatusSuppressed {
		return invitemail.ErrSuppressed
	}
	return nil
}

// mapError changes an error of the email client to an error of the port. The
// text has the status and the code, never the request or the link.
func mapError(err error) error {
	if errors.Is(err, context.Canceled) {
		return err
	}
	var ee *email.Error
	detail := "the request failed before an answer"
	if errors.As(err, &ee) {
		detail = fmt.Sprintf("status %d", ee.Status)
		if ee.Code != "" {
			detail += " " + strings.ReplaceAll(ee.Code, "\n", " ")
		}
	}
	var kind error
	switch {
	case errors.Is(err, email.ErrSenderNotAllowed):
		kind = invitemail.ErrSenderNotAllowed
	case errors.Is(err, email.ErrUnavailable), errors.Is(err, email.ErrIdempotencyInProgress),
		errors.Is(err, context.DeadlineExceeded):
		kind = invitemail.ErrUnavailable
	default:
		kind = invitemail.ErrRejected
	}
	return fmt.Errorf("%w: %s", kind, detail)
}
