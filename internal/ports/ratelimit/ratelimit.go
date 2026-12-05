// Package ratelimit is the port of the shared request rate limiter.
package ratelimit

import (
	"context"
	"time"
)

// Rule is the limit of one bucket.
type Rule struct {
	// Name is the bucket name, for example "token_ip".
	Name   string
	Limit  int64
	Window time.Duration
}

// Decision is the result of one Allow call.
type Decision struct {
	Allowed bool
	Count   int64
	// RetryAfter is set when Allowed is false.
	RetryAfter time.Duration
}

// Limiter counts requests in a fixed window.
type Limiter interface {
	// Allow counts one request for key in the fixed window of rule. An error
	// means the counters are not available.
	Allow(ctx context.Context, rule Rule, key string) (Decision, error)
}

// The names of the buckets.
const (
	BucketPublicMeta       = "public_meta"
	BucketOAuthPublic      = "oauth_public"
	BucketOAuthBackendIP   = "oauth_backend_ip"
	BucketTokenIP          = "token_ip"
	BucketIntrospectIP     = "introspect_ip"
	BucketTokenClient      = "token_client"
	BucketIntrospectClient = "introspect_client"
	BucketSetupInvite      = "setup_invite"
	BucketAPITokenCreate   = "api_token_create"
	BucketManifestPublish  = "manifest_publish"
	BucketMFAVerify        = "mfa_verify"
	BucketPasskey          = "passkey"
	BucketIdp              = "idp"
	// BucketAdminDenied limits the audit entries of the admin requests that the
	// scope check denies. The key is the principal ID.
	BucketAdminDenied = "admin_denied"
	// BucketAdminDeniedDaily is the longer limit of the same entries. The key is
	// the principal ID.
	BucketAdminDeniedDaily = "admin_denied_daily"
	// BucketTokenDenied limits the denied audit entries of the token requests.
	// The key is the client IP.
	BucketTokenDenied = "token_denied"
	// BucketTokenDeniedDaily is the longer limit of the same entries. The key is
	// the client IP.
	BucketTokenDeniedDaily = "token_denied_daily"
	// BucketTokenDeniedGlobal is the limit of the same entries for all clients.
	// It has one key.
	BucketTokenDeniedGlobal = "token_denied_global" //nolint:gosec // G101: This is the name of a bucket, not a credential.
	// BucketTokenDeniedClient limits the same entries of a registered client. The
	// key is the client ID. Only a registered client has such a key, so the number
	// of keys has a bound.
	BucketTokenDeniedClient = "token_denied_client" //nolint:gosec // G101: This is the name of a bucket, not a credential.
)

// Buckets lists the names of all buckets.
func Buckets() []string {
	return []string{
		BucketPublicMeta, BucketOAuthPublic, BucketOAuthBackendIP, BucketTokenIP, BucketIntrospectIP,
		BucketTokenClient, BucketIntrospectClient, BucketSetupInvite, BucketAPITokenCreate, BucketManifestPublish,
		BucketMFAVerify, BucketPasskey, BucketIdp, BucketAdminDenied, BucketAdminDeniedDaily,
		BucketTokenDenied, BucketTokenDeniedDaily, BucketTokenDeniedGlobal, BucketTokenDeniedClient,
	}
}

// The causes of a StoreError.
const (
	// CauseTimeout is a call that did not end before its time limit.
	CauseTimeout = "timeout"
	// CauseCanceled is a call that the caller canceled.
	CauseCanceled = "canceled"
	// CauseServer is an error reply of the store, for example NOPERM or OOM.
	CauseServer = "server"
	// CauseReply is a reply that the adapter cannot read.
	CauseReply = "reply"
	// CauseConnection is any other error, for example a refused connection.
	CauseConnection = "connection"
	// CauseUnknown is an error that is not a StoreError.
	CauseUnknown = "unknown"
)

// StoreError is the error of a Limiter when the counters are not available.
// It has the cause and the time that the call used.
type StoreError struct {
	// Cause is one of the Cause constants.
	Cause string
	// Elapsed is the time from the start of the call to the error.
	Elapsed time.Duration
	// Err is the error of the store.
	Err error
}

// Error returns the text of the wrapped error.
func (e *StoreError) Error() string {
	if e.Err == nil {
		return "rate limit store error: " + e.Cause
	}
	return e.Err.Error()
}

// Unwrap returns the wrapped error.
func (e *StoreError) Unwrap() error { return e.Err }
