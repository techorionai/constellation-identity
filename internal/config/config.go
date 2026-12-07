// Package config holds the configuration of the identity service. The values
// come from environment variables with the prefix IDENTITY_.
package config

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/techorionai/constellation-platform-go/clients/events"
	clientpg "github.com/techorionai/constellation-platform-go/clients/postgres"
	clientvk "github.com/techorionai/constellation-platform-go/clients/valkey"
	platformconfig "github.com/techorionai/constellation-platform-go/config"
	"github.com/techorionai/constellation-platform-go/health"
	"github.com/techorionai/constellation-platform-go/retention"
	"github.com/techorionai/constellation-platform-go/secrets"

	"github.com/techorionai/constellation-identity/internal/domain"
)

// Prefix is the prefix of all environment variables of the service.
const Prefix = "IDENTITY_"

// Minimum values of the key settings.
const (
	// MinPublishDelay is more than the refresh interval of a verifier (10
	// minutes) plus the key cache reload (1 minute) plus the JWKS max-age (5
	// minutes).
	MinPublishDelay = 20 * time.Minute
	MinRetireAfter  = 30 * time.Minute
)

// Limits of the time limit of one Valkey call.
const (
	DefaultValkeyCallTimeout = 5 * time.Second
	MinValkeyCallTimeout     = 500 * time.Millisecond
	MaxValkeyCallTimeout     = 8 * time.Second
)

// HTTP is the config of the public listener.
type HTTP struct {
	Addr string `env:"ADDR" envDefault:":8080"`
	// TrustedProxies is a list of CIDR ranges. The service uses the
	// X-Forwarded-For header only for a request from one of these ranges.
	TrustedProxies []string `env:"TRUSTED_PROXIES"`
}

// TrustedProxyPrefixes parses TrustedProxies.
func (h HTTP) TrustedProxyPrefixes() ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(h.TrustedProxies))
	for _, s := range h.TrustedProxies {
		p, err := netip.ParsePrefix(strings.TrimSpace(s))
		if err != nil {
			return nil, fmt.Errorf("%q is not a CIDR range", s)
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

// Limits of the setup, invite, session, password, and login settings.
const (
	MinSetupTTL         = 10 * time.Minute
	MaxSetupTTL         = 7 * 24 * time.Hour
	MinInviteTTL        = 10 * time.Minute
	MaxInviteTTL        = 30 * 24 * time.Hour
	MinIdleTimeout      = 5 * time.Minute
	MinAbsoluteTimeout  = time.Hour
	MaxAbsoluteTimeout  = 90 * 24 * time.Hour
	MinQueueTimeout     = 100 * time.Millisecond
	MaxQueueTimeout     = 30 * time.Second
	MinFailureWindow    = time.Minute
	MaxFailureWindow    = 24 * time.Hour
	MaxConcurrentHashes = 64
)

// Setup is the config of the first-admin setup token.
type Setup struct {
	TTL time.Duration `env:"TTL" envDefault:"24h"`
}

// Invite is the config of the invite tokens.
type Invite struct {
	TTL time.Duration `env:"TTL" envDefault:"72h"`
}

// Session is the config of the browser sessions.
type Session struct {
	IdleTimeout     time.Duration `env:"IDLE_TIMEOUT" envDefault:"12h"`
	AbsoluteTimeout time.Duration `env:"ABSOLUTE_TIMEOUT" envDefault:"168h"`
}

// Policy returns the session policy.
func (s Session) Policy() domain.SessionPolicy {
	return domain.SessionPolicy{IdleTimeout: s.IdleTimeout, AbsoluteTimeout: s.AbsoluteTimeout}
}

// Password is the config of the password hash.
type Password struct {
	MaxConcurrent int           `env:"MAX_CONCURRENT" envDefault:"4"`
	QueueTimeout  time.Duration `env:"QUEUE_TIMEOUT" envDefault:"2s"`
}

// Login is the config of the login failure limit.
type Login struct {
	MaxFailuresPerEmail int           `env:"MAX_FAILURES_PER_EMAIL" envDefault:"5"`
	MaxFailuresPerIP    int           `env:"MAX_FAILURES_PER_IP" envDefault:"50"`
	FailureWindow       time.Duration `env:"FAILURE_WINDOW" envDefault:"15m"`
}

// Limits of the MFA settings.
const (
	MinTOTPIssuerLength = 1
	MaxTOTPIssuerLength = 64
	MaxMFAFailures      = 100
)

// MFA is the config of the second factor.
type MFA struct {
	// RequireForAdmins turns on the rule "MFA for admins".
	RequireForAdmins bool `env:"REQUIRE_FOR_ADMINS" envDefault:"true"`
	// TOTPIssuer is the issuer name in the authenticator app.
	TOTPIssuer string `env:"TOTP_ISSUER" envDefault:"Constellation"`
	// MaxFailuresPerUser is the number of failed second factor tries of one
	// user in FailureWindow.
	MaxFailuresPerUser int           `env:"MAX_FAILURES_PER_USER" envDefault:"10"`
	FailureWindow      time.Duration `env:"FAILURE_WINDOW" envDefault:"15m"`
}

// Limits of the WebAuthn settings.
const (
	MinRPNameLength = 1
	MaxRPNameLength = 64
)

// WebAuthn is the config of the passkeys.
type WebAuthn struct {
	// Enabled turns the passkeys on. An issuer with an IP address as host turns
	// them off, because WebAuthn does not accept an IP address as the RP ID.
	Enabled bool `env:"ENABLED" envDefault:"true"`
	// RPName is the name of the relying party that the authenticator shows.
	RPName string `env:"RP_NAME" envDefault:"Constellation"`
}

// Limits of the upstream login settings.
const (
	MinIDPClientIDLength = 1
	MaxIDPClientIDLength = 256
	MinIDPHTTPTimeout    = time.Second
	MaxIDPHTTPTimeout    = 25 * time.Second
)

// GoogleIDP is the config of the login with Google. The provider is on when
// the client ID is set. The client secret is in the secrets store.
type GoogleIDP struct {
	ClientID string `env:"CLIENT_ID"`
	// AllowedDomains limits the login to the Google hosted domains (the claim
	// hd). An empty list allows all accounts.
	AllowedDomains []string `env:"ALLOWED_DOMAINS"`
}

// MicrosoftIDP is the config of the login with Microsoft work accounts. The
// provider is on when the client ID is set.
type MicrosoftIDP struct {
	ClientID string `env:"CLIENT_ID"`
	// Tenant is a tenant GUID or "organizations". The values "common" and
	// "consumers" allow personal accounts and are not allowed.
	Tenant string `env:"TENANT" envDefault:"organizations"`
}

// IDP is the config of the login with an upstream identity provider.
type IDP struct {
	Google    GoogleIDP    `envPrefix:"GOOGLE__"`
	Microsoft MicrosoftIDP `envPrefix:"MICROSOFT__"`
	// HTTPTimeout is the one deadline for all outbound calls of one request.
	HTTPTimeout time.Duration `env:"HTTP_TIMEOUT" envDefault:"10s"`
}

// Providers returns the names of the providers that are on, in the order of the
// pages.
func (i IDP) Providers() []string {
	var out []string
	if i.Google.ClientID != "" {
		out = append(out, domain.ProviderGoogle)
	}
	if i.Microsoft.ClientID != "" {
		out = append(out, domain.ProviderMicrosoft)
	}
	return out
}

// Retention is the config of the retention jobs. A job deletes the rows 7 days
// after the end of the token or session, unless Period says otherwise.
type Retention struct {
	Tokens               retention.Config `envPrefix:"TOKENS__"`
	Sessions             retention.Config `envPrefix:"SESSIONS__"`
	RefreshTokens        retention.Config `envPrefix:"REFRESH_TOKENS__"`
	RefreshTokenFamilies retention.Config `envPrefix:"REFRESH_TOKEN_FAMILIES__"`
	APITokens            retention.Config `envPrefix:"API_TOKENS__"`
	// AuditOutbox and AuditStream are the jobs of the audit outbox table and of
	// the audit stream. The default period is 7 days.
	AuditOutbox retention.Config `envPrefix:"AUDIT_OUTBOX__"`
	AuditStream retention.Config `envPrefix:"AUDIT_STREAM__"`
	// Outbox and EventStream are the jobs of the event outbox table and of the
	// event stream. The default period is 72 hours.
	Outbox      retention.Config `envPrefix:"OUTBOX__"`
	EventStream retention.Config `envPrefix:"EVENT_STREAM__"`
}

// Limits of the OIDC settings.
const (
	MinAuthRequestTTL = time.Minute
	MaxAuthRequestTTL = time.Hour
	MinCodeTTL        = 10 * time.Second
	MaxCodeTTL        = 10 * time.Minute
	MinUserTokenTTL   = time.Minute
	MaxUserTokenTTL   = time.Hour
)

// OIDC is the config of the authorization code flow.
type OIDC struct {
	AuthRequestTTL time.Duration `env:"AUTH_REQUEST_TTL" envDefault:"10m"`
	CodeTTL        time.Duration `env:"CODE_TTL" envDefault:"60s"`
	UserTokenTTL   time.Duration `env:"USER_TOKEN_TTL" envDefault:"15m"`
}

// Limits of the API token settings.
const (
	MaxAPITokenTTLDays    = 365
	MaxAPITokensPerUser   = 500
	maxAPITokenTTLDaysMin = 1
)

// APIToken is the config of the personal API tokens.
type APIToken struct {
	DefaultTTLDays int `env:"DEFAULT_TTL_DAYS" envDefault:"90"`
	MaxTTLDays     int `env:"MAX_TTL_DAYS" envDefault:"365"`
	MaxPerUser     int `env:"MAX_PER_USER" envDefault:"50"`
}

// DefaultRetentionPeriod is the default age after which the retention jobs
// delete expired tokens and sessions.
const DefaultRetentionPeriod = 7 * 24 * time.Hour

// DefaultEventRetentionPeriod is the default age after which the retention jobs
// delete the published rows of the event outbox and the old entries of the
// event stream.
const DefaultEventRetentionPeriod = 72 * time.Hour

// Keys is the config of the signing key lifecycle.
type Keys struct {
	RotationPeriod time.Duration `env:"ROTATION_PERIOD" envDefault:"2160h"`
	PublishDelay   time.Duration `env:"PUBLISH_DELAY" envDefault:"1h"`
	RetireAfter    time.Duration `env:"RETIRE_AFTER" envDefault:"24h"`
}

// Config is the config of the service.
type Config struct {
	LogLevel    slog.Level      `env:"LOG_LEVEL" envDefault:"INFO"`
	Issuer      string          `env:"ISSUER,required"`
	HTTP        HTTP            `envPrefix:"HTTP__"`
	Admin       health.Config   `envPrefix:"ADMIN__"`
	Database    clientpg.Config `envPrefix:"DATABASE__"`
	Valkey      clientvk.Config `envPrefix:"VALKEY__"`
	Secrets     secrets.Config  `envPrefix:"SECRETS__"`
	Keys        Keys            `envPrefix:"KEYS__"`
	Setup       Setup           `envPrefix:"SETUP__"`
	Invite      Invite          `envPrefix:"INVITE__"`
	Session     Session         `envPrefix:"SESSION__"`
	Password    Password        `envPrefix:"PASSWORD__"`
	Login       Login           `envPrefix:"LOGIN__"`
	MFA         MFA             `envPrefix:"MFA__"`
	WebAuthn    WebAuthn        `envPrefix:"WEBAUTHN__"`
	Retention   Retention       `envPrefix:"RETENTION__"`
	OIDC        OIDC            `envPrefix:"OIDC__"`
	IDP         IDP             `envPrefix:"IDP__"`
	APIToken    APIToken        `envPrefix:"API_TOKEN__"`
	RateLimit   RateLimit       `envPrefix:"RATE_LIMIT__"`
	ClientsFile string          `env:"CLIENTS_FILE"`
	// ValkeyCallTimeout is the time limit of one call of the Valkey adapters.
	ValkeyCallTimeout time.Duration `env:"VALKEY_CALL_TIMEOUT" envDefault:"5s"`
	// Events is the client of the events service. The service registers its
	// event types with it. The URL is required and has no default.
	Events events.Config `envPrefix:"EVENTS__"`
	// Email is the client of the email service. Only the command invite uses it.
	// No variable is required, so the service and the other commands start
	// without them. ValidateEmail checks them.
	Email Email `envPrefix:"EMAIL__"`
}

// Load reads the environment and checks the values.
func Load() (Config, error) {
	var cfg Config
	if err := platformconfig.Load(Prefix, &cfg); err != nil {
		return Config{}, err
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// Validate checks the values that the env loader cannot check. Each error
// names its variable.
func (c Config) Validate() error {
	var errs []error
	if err := ValidateIssuer(c.Issuer); err != nil {
		errs = append(errs, fmt.Errorf("%sISSUER: %w", Prefix, err))
	}
	if c.ValkeyCallTimeout < MinValkeyCallTimeout || c.ValkeyCallTimeout > MaxValkeyCallTimeout {
		errs = append(errs, fmt.Errorf("%sVALKEY_CALL_TIMEOUT must be from %s to %s", Prefix, MinValkeyCallTimeout, MaxValkeyCallTimeout))
	}
	errs = append(errs, c.Keys.Validate()...)
	errs = append(errs, c.validateUsers()...)
	errs = append(errs, c.RateLimit.Validate()...)
	errs = append(errs, c.IDP.Validate()...)
	return errors.Join(errs...)
}

// validateUsers checks the settings of the users, the sessions, and the login.
func (c Config) validateUsers() []error {
	var errs []error
	bad := func(name, rule string) { errs = append(errs, fmt.Errorf("%s%s %s", Prefix, name, rule)) }
	if c.Setup.TTL < MinSetupTTL || c.Setup.TTL > MaxSetupTTL {
		bad("SETUP__TTL", fmt.Sprintf("must be from %s to %s", MinSetupTTL, MaxSetupTTL))
	}
	if c.Invite.TTL < MinInviteTTL || c.Invite.TTL > MaxInviteTTL {
		bad("INVITE__TTL", fmt.Sprintf("must be from %s to %s", MinInviteTTL, MaxInviteTTL))
	}
	if c.Session.AbsoluteTimeout < MinAbsoluteTimeout || c.Session.AbsoluteTimeout > MaxAbsoluteTimeout {
		bad("SESSION__ABSOLUTE_TIMEOUT", fmt.Sprintf("must be from %s to %s", MinAbsoluteTimeout, MaxAbsoluteTimeout))
	}
	if c.Session.IdleTimeout < MinIdleTimeout || c.Session.IdleTimeout > c.Session.AbsoluteTimeout {
		bad("SESSION__IDLE_TIMEOUT", fmt.Sprintf("must be from %s to %sSESSION__ABSOLUTE_TIMEOUT", MinIdleTimeout, Prefix))
	}
	if c.Password.MaxConcurrent < 1 || c.Password.MaxConcurrent > MaxConcurrentHashes {
		bad("PASSWORD__MAX_CONCURRENT", fmt.Sprintf("must be from 1 to %d", MaxConcurrentHashes))
	}
	if c.Password.QueueTimeout < MinQueueTimeout || c.Password.QueueTimeout > MaxQueueTimeout {
		bad("PASSWORD__QUEUE_TIMEOUT", fmt.Sprintf("must be from %s to %s", MinQueueTimeout, MaxQueueTimeout))
	}
	if c.Login.MaxFailuresPerEmail < 1 || c.Login.MaxFailuresPerEmail > 100 {
		bad("LOGIN__MAX_FAILURES_PER_EMAIL", "must be from 1 to 100")
	}
	if c.Login.MaxFailuresPerIP < 1 || c.Login.MaxFailuresPerIP > 10000 {
		bad("LOGIN__MAX_FAILURES_PER_IP", "must be from 1 to 10000")
	}
	if c.Login.FailureWindow < MinFailureWindow || c.Login.FailureWindow > MaxFailureWindow {
		bad("LOGIN__FAILURE_WINDOW", fmt.Sprintf("must be from %s to %s", MinFailureWindow, MaxFailureWindow))
	}
	if n := utf8.RuneCountInString(c.MFA.TOTPIssuer); n < MinTOTPIssuerLength || n > MaxTOTPIssuerLength {
		bad("MFA__TOTP_ISSUER", fmt.Sprintf("must have %d to %d characters", MinTOTPIssuerLength, MaxTOTPIssuerLength))
	}
	if n := utf8.RuneCountInString(c.WebAuthn.RPName); n < MinRPNameLength || n > MaxRPNameLength {
		bad("WEBAUTHN__RP_NAME", fmt.Sprintf("must have %d to %d characters", MinRPNameLength, MaxRPNameLength))
	}
	if c.MFA.MaxFailuresPerUser < 1 || c.MFA.MaxFailuresPerUser > MaxMFAFailures {
		bad("MFA__MAX_FAILURES_PER_USER", fmt.Sprintf("must be from 1 to %d", MaxMFAFailures))
	}
	if c.MFA.FailureWindow < MinFailureWindow || c.MFA.FailureWindow > MaxFailureWindow {
		bad("MFA__FAILURE_WINDOW", fmt.Sprintf("must be from %s to %s", MinFailureWindow, MaxFailureWindow))
	}
	if _, err := c.HTTP.TrustedProxyPrefixes(); err != nil {
		bad("HTTP__TRUSTED_PROXIES", "has a value that is not a CIDR range: "+err.Error())
	}
	if err := c.Retention.Tokens.Validate(); err != nil {
		bad("RETENTION__TOKENS__*", err.Error())
	}
	if err := c.Retention.Sessions.Validate(); err != nil {
		bad("RETENTION__SESSIONS__*", err.Error())
	}
	if err := c.Retention.RefreshTokens.Validate(); err != nil {
		bad("RETENTION__REFRESH_TOKENS__*", err.Error())
	}
	if err := c.Retention.RefreshTokenFamilies.Validate(); err != nil {
		bad("RETENTION__REFRESH_TOKEN_FAMILIES__*", err.Error())
	}
	if err := c.Retention.APITokens.Validate(); err != nil {
		bad("RETENTION__API_TOKENS__*", err.Error())
	}
	if err := c.Retention.AuditOutbox.Validate(); err != nil {
		bad("RETENTION__AUDIT_OUTBOX__*", err.Error())
	}
	if err := c.Retention.AuditStream.Validate(); err != nil {
		bad("RETENTION__AUDIT_STREAM__*", err.Error())
	}
	if err := c.Retention.Outbox.Validate(); err != nil {
		bad("RETENTION__OUTBOX__*", err.Error())
	}
	if err := c.Retention.EventStream.Validate(); err != nil {
		bad("RETENTION__EVENT_STREAM__*", err.Error())
	}
	if c.APIToken.MaxTTLDays < maxAPITokenTTLDaysMin || c.APIToken.MaxTTLDays > MaxAPITokenTTLDays {
		bad("API_TOKEN__MAX_TTL_DAYS", fmt.Sprintf("must be from %d to %d", maxAPITokenTTLDaysMin, MaxAPITokenTTLDays))
	}
	if c.APIToken.DefaultTTLDays < maxAPITokenTTLDaysMin || c.APIToken.DefaultTTLDays > c.APIToken.MaxTTLDays {
		bad("API_TOKEN__DEFAULT_TTL_DAYS", fmt.Sprintf("must be from %d to %sAPI_TOKEN__MAX_TTL_DAYS", maxAPITokenTTLDaysMin, Prefix))
	}
	if c.APIToken.MaxPerUser < 1 || c.APIToken.MaxPerUser > MaxAPITokensPerUser {
		bad("API_TOKEN__MAX_PER_USER", fmt.Sprintf("must be from 1 to %d", MaxAPITokensPerUser))
	}
	if c.OIDC.AuthRequestTTL < MinAuthRequestTTL || c.OIDC.AuthRequestTTL > MaxAuthRequestTTL {
		bad("OIDC__AUTH_REQUEST_TTL", fmt.Sprintf("must be from %s to %s", MinAuthRequestTTL, MaxAuthRequestTTL))
	}
	if c.OIDC.CodeTTL < MinCodeTTL || c.OIDC.CodeTTL > MaxCodeTTL {
		bad("OIDC__CODE_TTL", fmt.Sprintf("must be from %s to %s", MinCodeTTL, MaxCodeTTL))
	}
	if c.OIDC.UserTokenTTL < MinUserTokenTTL || c.OIDC.UserTokenTTL > MaxUserTokenTTL {
		bad("OIDC__USER_TOKEN_TTL", fmt.Sprintf("must be from %s to %s", MinUserTokenTTL, MaxUserTokenTTL))
	}
	return errs
}

// Validate checks the upstream login settings. Each error names its variable.
func (i IDP) Validate() []error {
	var errs []error
	bad := func(name, rule string) { errs = append(errs, fmt.Errorf("%sIDP__%s %s", Prefix, name, rule)) }
	for name, id := range map[string]string{"GOOGLE__CLIENT_ID": i.Google.ClientID, "MICROSOFT__CLIENT_ID": i.Microsoft.ClientID} {
		if id == "" {
			continue
		}
		if n := utf8.RuneCountInString(id); n < MinIDPClientIDLength || n > MaxIDPClientIDLength || strings.TrimSpace(id) != id {
			bad(name, fmt.Sprintf("must have %d to %d characters, with no space at the start or the end", MinIDPClientIDLength, MaxIDPClientIDLength))
		}
	}
	if !domain.ValidMicrosoftTenant(i.Microsoft.Tenant) {
		bad("MICROSOFT__TENANT", "must be a tenant GUID or organizations. The values common and consumers allow personal accounts")
	}
	for _, d := range i.Google.AllowedDomains {
		if d = strings.TrimSpace(d); d == "" || strings.ContainsAny(d, " @/:") {
			bad("GOOGLE__ALLOWED_DOMAINS", "must be a comma list of domain names")
			break
		}
	}
	if i.HTTPTimeout < MinIDPHTTPTimeout || i.HTTPTimeout > MaxIDPHTTPTimeout {
		bad("HTTP_TIMEOUT", fmt.Sprintf("must be from %s to %s", MinIDPHTTPTimeout, MaxIDPHTTPTimeout))
	}
	return errs
}

// Policy returns the key policy.
func (k Keys) Policy() domain.KeyPolicy {
	return domain.KeyPolicy{RotationPeriod: k.RotationPeriod, PublishDelay: k.PublishDelay, RetireAfter: k.RetireAfter}
}

// Validate checks the key settings.
func (k Keys) Validate() []error {
	var errs []error
	if k.PublishDelay < MinPublishDelay {
		errs = append(errs, fmt.Errorf("%sKEYS__PUBLISH_DELAY must be %s or more", Prefix, MinPublishDelay))
	}
	if k.RetireAfter < MinRetireAfter {
		errs = append(errs, fmt.Errorf("%sKEYS__RETIRE_AFTER must be %s or more", Prefix, MinRetireAfter))
	}
	if k.RotationPeriod <= k.PublishDelay {
		errs = append(errs, fmt.Errorf("%sKEYS__ROTATION_PERIOD must be more than %sKEYS__PUBLISH_DELAY", Prefix, Prefix))
	}
	return errs
}

// ValidateIssuer checks the issuer URL. It must be absolute, with no query and
// no fragment, no white space, no trailing slash, and a port from 1 to 65535
// if it has a port. The scheme must be https. The scheme http is accepted only for
// localhost, 127.0.0.1, and [::1].
func ValidateIssuer(s string) error {
	if s == "" {
		return errors.New("is required")
	}
	for _, r := range s {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return errors.New("must have no white space and no control characters")
		}
	}
	u, err := url.Parse(s)
	if err != nil {
		return errors.New("is not a valid URL")
	}
	if !u.IsAbs() || u.Host == "" || u.Hostname() == "" {
		return errors.New("must be an absolute URL")
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(s, "#") {
		return errors.New("must have no query and no fragment")
	}
	if u.User != nil {
		return errors.New("must have no user information")
	}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return errors.New("must have a port from 1 to 65535")
		}
	}
	if strings.HasSuffix(u.Path, "/") {
		return errors.New("must not end with a slash")
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		switch u.Hostname() {
		case "localhost", "127.0.0.1", "::1":
			return nil
		}
		return errors.New("must use https. http is allowed only for localhost, 127.0.0.1, and [::1]")
	default:
		return errors.New("must use https")
	}
}

// ValidateEvents checks the settings of the events client. The URL must be an
// https URL, or an http URL with IDENTITY_EVENTS__ALLOW_INSECURE_HTTP. Only the
// command that runs the service needs these settings, so Load does not call
// this method. The break-glass subcommands do not use the events service.
func (c Config) ValidateEvents() error {
	var errs []error
	u, err := url.Parse(c.Events.URL)
	switch {
	case c.Events.URL == "":
		errs = append(errs, fmt.Errorf("%sEVENTS__URL is required", Prefix))
	case err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https"):
		errs = append(errs, fmt.Errorf("%sEVENTS__URL is not a valid http or https URL", Prefix))
	case u.Scheme == "http" && !c.Events.AllowInsecureHTTP:
		errs = append(errs, fmt.Errorf("%sEVENTS__URL must use https. Set %sEVENTS__ALLOW_INSECURE_HTTP only for local use", Prefix, Prefix))
	}
	if c.Events.Timeout <= 0 {
		errs = append(errs, fmt.Errorf("%sEVENTS__TIMEOUT must be more than 0", Prefix))
	}
	return errors.Join(errs...)
}

// Email is the config of the email client and of the sender of the invite
// email.
type Email struct {
	// URL is the base URL of the email service.
	URL string `env:"URL"`
	// Timeout is the time limit of one request.
	Timeout time.Duration `env:"TIMEOUT" envDefault:"10s"`
	// AllowInsecureHTTP permits http for URL. Use it only for a local network.
	AllowInsecureHTTP bool `env:"ALLOW_INSECURE_HTTP" envDefault:"false"`
	// From is the address of the sender. A sender rule of the app identity must
	// allow it in the email service.
	From string `env:"FROM"`
	// FromName is the display name of the sender. It is optional.
	FromName string `env:"FROM_NAME"`
}

// maxSenderNameLength is the largest length of a display name that the email
// service accepts.
const maxSenderNameLength = 100

// ValidateEmail checks the settings of the email client and of the sender. Only
// the command invite needs them, so Load does not call this method. A bad value
// gives an error from the email service after the user and the invite exist, so
// the command checks the values first.
func (c Config) ValidateEmail() error {
	var errs []error
	u, err := url.Parse(c.Email.URL)
	switch {
	case c.Email.URL == "":
		errs = append(errs, fmt.Errorf("%sEMAIL__URL is required", Prefix))
	case err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https"):
		errs = append(errs, fmt.Errorf("%sEMAIL__URL is not a valid http or https URL", Prefix))
	case u.Scheme == "http" && !c.Email.AllowInsecureHTTP:
		errs = append(errs, fmt.Errorf("%sEMAIL__URL must use https. Set %sEMAIL__ALLOW_INSECURE_HTTP only for local use", Prefix, Prefix))
	}
	if c.Email.Timeout <= 0 {
		errs = append(errs, fmt.Errorf("%sEMAIL__TIMEOUT must be more than 0", Prefix))
	}
	if c.Email.From == "" {
		errs = append(errs, fmt.Errorf("%sEMAIL__FROM is required", Prefix))
	} else if _, err := domain.NormalizeEmail(c.Email.From); err != nil {
		errs = append(errs, fmt.Errorf("%sEMAIL__FROM is not a valid email address", Prefix))
	}
	if utf8.RuneCountInString(c.Email.FromName) > maxSenderNameLength {
		errs = append(errs, fmt.Errorf("%sEMAIL__FROM_NAME has more than %d characters", Prefix, maxSenderNameLength))
	}
	if strings.IndexFunc(c.Email.FromName, unicode.IsControl) >= 0 {
		errs = append(errs, fmt.Errorf("%sEMAIL__FROM_NAME has a control character", Prefix))
	}
	return errors.Join(errs...)
}
