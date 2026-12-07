package domain

import (
	"crypto/ecdh"
	"encoding/base64"
	"errors"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// ClientType is the type of an OAuth client.
type ClientType string

// ClientTypeService is a service client. It uses private_key_jwt.
const ClientTypeService ClientType = "service"

// ClientSource tells where a client comes from.
type ClientSource string

// The sources of a client.
const (
	SourceConfig ClientSource = "config"
	SourceAPI    ClientSource = "api"
)

// Client is an OAuth client.
type Client struct {
	ID        string
	Type      ClientType
	App       string
	Name      string
	Disabled  bool
	Source    ClientSource
	CreatedAt time.Time
	UpdatedAt time.Time
	// RedirectURIs and PostLogoutRedirectURIs are the registered URIs of a public
	// client.
	RedirectURIs           []string
	PostLogoutRedirectURIs []string
}

// ClientKey is a public key of a client.
type ClientKey struct {
	ClientID  string
	KID       string
	PublicJWK PublicJWK
	CreatedAt time.Time
}

// ClientConfig is a client with its keys, as the clients file gives it.
type ClientConfig struct {
	Client Client
	Keys   []ClientKey
	// Roles are the role assignments of the file. They have the source config.
	Roles []RoleRef
}

// IdentityApp is the application key of the identity service.
const IdentityApp = "identity"

var appKeyPattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)

var clientIDPattern = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)

// ValidClientID reports whether s is a client ID. It is an app key that can also
// have hyphens, for example admin-ui.
func ValidClientID(s string) bool { return clientIDPattern.MatchString(s) }

// ValidAppKey reports whether s is an application key.
func ValidAppKey(s string) bool { return appKeyPattern.MatchString(s) }

// privateJWKFields are the members of a private JWK. A public key must have
// none of them.
var privateJWKFields = map[string]bool{"d": true, "p": true, "q": true, "dp": true, "dq": true, "qi": true, "k": true, "oth": true}

// IsPrivateJWKField reports whether name is a member of a private JWK.
func IsPrivateJWKField(name string) bool { return privateJWKFields[name] }

// ValidatePublicJWK checks that jwk is a public EC P-256 key with a point on
// the curve.
func ValidatePublicJWK(jwk PublicJWK) error {
	if jwk.Kty != "EC" {
		return errors.New("kty must be EC")
	}
	if jwk.Crv != "P-256" {
		return errors.New("crv must be P-256")
	}
	x, err := base64.RawURLEncoding.DecodeString(jwk.X)
	if err != nil || len(x) != 32 {
		return errors.New("x must be 32 bytes in base64url form")
	}
	y, err := base64.RawURLEncoding.DecodeString(jwk.Y)
	if err != nil || len(y) != 32 {
		return errors.New("y must be 32 bytes in base64url form")
	}
	point := append([]byte{4}, append(x, y...)...)
	if _, err := ecdh.P256().NewPublicKey(point); err != nil {
		return errors.New("the point is not on the curve P-256")
	}
	return nil
}

// ReservedClientID is the client ID of the identity service itself. It is the
// sub and the client_id of the internal token that the service makes for the
// events service. No client row can have it, so the audit entries of the
// internal token never agree with a registered client.
const ReservedClientID = IdentityApp

// IsReservedClientID reports whether id is the reserved client ID.
func IsReservedClientID(id string) bool { return id == ReservedClientID }

// ClientLink is the data of an enabled public client that the "what next" page
// needs to link to the app.
type ClientLink struct {
	Name string
	App  string
	// PostLogoutRedirectURIs and LoginRedirectURIs are the registered URIs.
	PostLogoutRedirectURIs []string
	LoginRedirectURIs      []string
}

// HomeURL returns the URL of the home page of the app, or an empty string.
// It is one post-logout redirect URI. If the client has no usable one, it is the
// origin of one login redirect URI. A login redirect URI is a callback path, so
// the link must not use it as it is.
func (l ClientLink) HomeURL() string {
	if u := pickHomeURI(l.PostLogoutRedirectURIs); u != "" {
		return u
	}
	if u := pickHomeURI(l.LoginRedirectURIs); u != "" {
		o, _ := RedirectOrigin(u)
		return o
	}
	return ""
}

// pickHomeURI selects one URI of the list. It skips a loopback URI with no
// port, because such a URI matches all ports. It prefers https. In each group
// it selects the lowest URI in text order. The result does not depend on the
// order of the list.
func pickHomeURI(uris []string) string {
	best := ""
	for _, raw := range uris {
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
			continue
		}
		if u.Port() == "" && isLoopbackHost(u.Hostname()) {
			continue
		}
		if best == "" || betterHomeURI(raw, best) {
			best = raw
		}
	}
	return best
}

func betterHomeURI(a, b string) bool {
	aSecure, bSecure := strings.HasPrefix(a, "https://"), strings.HasPrefix(b, "https://")
	if aSecure != bSecure {
		return aSecure
	}
	return a < b
}
