// Package pages holds the HTML pages of the identity service: login, logout,
// first-admin setup, and invite accept. The pages are server-side HTML with no
// JavaScript. They are primary adapters and call internal/app only.
package pages

import (
	"bytes"
	"context"
	"embed"
	"errors"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"time"

	"github.com/techorionai/constellation-platform-go/auth"
	"github.com/techorionai/constellation-platform-go/executor"

	"github.com/techorionai/constellation-identity/internal/app/commands"
	"github.com/techorionai/constellation-identity/internal/app/queries"
	"github.com/techorionai/constellation-identity/internal/domain"
	"github.com/techorionai/constellation-identity/internal/handlers/http/clientip"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed assets/pages.css assets/passkey.js assets/favicon.svg
var assetFS embed.FS

// CookieName is the name of the session cookie. The prefix __Host- makes the
// browser accept the cookie only with Secure, Path=/, and no Domain.
const CookieName = "__Host-constellation_session"

// maxFormBytes is the largest request body of a page.
const maxFormBytes = 64 << 10

// Paths are the URL patterns that the handler of the pages serves. Register
// them on the router of the public server.
var Paths = []string{"/login", "/login/done", "/login/mfa", "/logout", "/setup", "/invite", "/assets/pages.css", "/assets/favicon.svg", "/favicon.ico",
	"/assets/passkey.js", "/oauth/authorize", "/oauth/authorize/continue", "/oauth/end_session",
	"/account/security", "/account/totp", "/account/totp/remove", "/account/recovery-codes",
	"/account/passkeys", "/account/passkeys/", "/login/passkey/", "/login/mfa/passkey/",
	"/login/oidc/", "/account/identity-links/", "/account/password"}

// Deps are the use cases and the settings of the pages.
type Deps struct {
	Setup   executor.ExecutorWithReturn[commands.CompleteSetup, commands.IssuedSession]
	Invite  executor.ExecutorWithReturn[commands.AcceptInvite, commands.IssuedSession]
	Login   executor.ExecutorWithReturn[commands.Login, commands.IssuedSession]
	Logout  executor.Executor[commands.Logout]
	Session executor.ExecutorWithReturn[queries.SessionFromCookie, queries.SessionResult]
	// AppLinks lists the links to the apps of the enabled public clients. It can be nil.
	AppLinks   executor.ExecutorWithReturn[queries.AppLinks, []queries.AppLink]
	Touch      executor.Executor[commands.TouchSession]
	CheckToken executor.ExecutorWithReturn[queries.CheckOneTimeToken, bool]
	// The use cases of the authorization code flow and of the end session.
	Authorize         executor.ExecutorWithReturn[commands.Authorize, commands.AuthorizeOutcome]
	Continue          executor.ExecutorWithReturn[commands.Continue, commands.AuthorizeOutcome]
	LookupAuthRequest executor.ExecutorWithReturn[string, commands.AuthRequestInfo]
	EndSession        executor.ExecutorWithReturn[commands.EndSession, commands.EndSessionOutcome]
	ConfirmEndSession executor.Executor[string]
	// MFA holds the use cases of the second factor and of the account pages.
	MFA *commands.MFA
	// Idp, IdentityLinks, and Providers are the use cases and the settings of the
	// upstream logins. Providers lists the providers that are on, in the order of
	// the pages. A page has no upstream login when Providers is empty.
	Idp           *commands.Idp
	IdentityLinks *commands.IdentityLinks
	Providers     []string
	// SetPassword sets the first password of a user that has none.
	SetPassword *commands.SetPasswordCommand
	// PasskeysOn turns on the routes of the passkeys, the script, and the buttons.
	PasskeysOn bool
	// Issuer is the issuer URL of the service. An https issuer turns on the
	// Strict-Transport-Security header.
	Issuer string
	// RateLimits counts the requests of the IP buckets of the pages. It can be nil.
	RateLimits *commands.RateLimits
	Log        *slog.Logger
	// Now is the clock for the cookie. The default is time.Now.
	Now func() time.Time
}

// Handler serves the pages.
type Handler struct {
	d    Deps
	log  *slog.Logger
	tmpl *template.Template
	css  []byte
	js   []byte
	icon []byte
	now  func() time.Time
}

// New makes the handler.
func New(d Deps) (*Handler, error) {
	tmpl, err := template.ParseFS(templateFS, "templates/*.html")
	if err != nil {
		return nil, err
	}
	css, err := fs.ReadFile(assetFS, "assets/pages.css")
	if err != nil {
		return nil, err
	}
	js, err := fs.ReadFile(assetFS, "assets/passkey.js")
	if err != nil {
		return nil, err
	}
	icon, err := fs.ReadFile(assetFS, "assets/favicon.svg")
	if err != nil {
		return nil, err
	}
	h := &Handler{d: d, log: d.Log, tmpl: tmpl, css: css, js: js, icon: icon, now: d.Now}
	if h.log == nil {
		h.log = slog.Default()
	}
	if h.now == nil {
		h.now = time.Now
	}
	return h, nil
}

// Routes returns the router of the pages. A POST page is behind the cross
// origin check of the standard library, and the rate limit runs inside this
// check, so a refused cross-site request does not use a bucket. All pages get the security headers.
func (h *Handler) Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /login", h.loginForm)
	mux.HandleFunc("POST /login", h.login)
	mux.HandleFunc("GET /login/mfa", h.mfaForm)
	mux.HandleFunc("POST /login/mfa", h.mfaVerify)
	mux.HandleFunc("GET /account/security", h.securityPage)
	mux.HandleFunc("GET /account/totp", h.totpSetupForm)
	mux.HandleFunc("POST /account/totp", h.totpSetup)
	mux.HandleFunc("POST /account/totp/remove", h.totpRemove)
	mux.HandleFunc("POST /account/recovery-codes", h.recoveryCodes)
	mux.HandleFunc("GET /account/passkeys", h.passkeysForm)
	mux.HandleFunc("POST /account/passkeys/options", h.passkeyRegisterOptions)
	mux.HandleFunc("POST /account/passkeys/finish", h.passkeyRegisterFinish)
	mux.HandleFunc("POST /account/passkeys/{id}/rename", h.passkeyRename)
	mux.HandleFunc("POST /account/passkeys/{id}/remove", h.passkeyRemove)
	mux.HandleFunc("POST /login/passkey/options", h.passkeyLoginOptions)
	mux.HandleFunc("POST /login/passkey/finish", h.passkeyLoginFinish)
	mux.HandleFunc("POST /login/mfa/passkey/options", h.mfaPasskeyOptions)
	mux.HandleFunc("POST /login/mfa/passkey/finish", h.mfaPasskeyFinish)
	mux.HandleFunc("GET /assets/passkey.js", h.passkeyScript)
	mux.HandleFunc("GET /login/oidc/{provider}", h.idpStart)
	mux.HandleFunc("GET /login/oidc/{provider}/callback", h.idpCallback)
	mux.HandleFunc("GET /account/identity-links/{provider}/link", h.linkConfirmForm)
	mux.HandleFunc("POST /account/identity-links/{provider}/link", h.linkConfirm)
	mux.HandleFunc("POST /account/identity-links/{provider}/remove", h.linkRemove)
	mux.HandleFunc("POST /account/identity-links/passkey/options", h.linkPasskeyOptions)
	mux.HandleFunc("POST /account/identity-links/passkey/link", h.linkPasskeyFinish)
	mux.HandleFunc("POST /account/identity-links/passkey/remove", h.linkRemovePasskey)
	mux.HandleFunc("GET /account/password", h.passwordForm)
	mux.HandleFunc("POST /account/password", h.passwordSet)
	mux.HandleFunc("GET /login/done", h.loginDone)
	mux.HandleFunc("POST /logout", h.logout)
	mux.HandleFunc("GET /setup", h.setupForm)
	mux.HandleFunc("POST /setup", h.setup)
	mux.HandleFunc("GET /invite", h.inviteForm)
	mux.HandleFunc("POST /invite", h.invite)
	mux.HandleFunc("GET /assets/pages.css", h.stylesheet)
	mux.HandleFunc("GET /assets/favicon.svg", h.favicon)
	mux.HandleFunc("GET /favicon.ico", h.favicon)
	mux.HandleFunc("GET /oauth/authorize", h.authorize)
	mux.HandleFunc("GET /oauth/authorize/continue", h.authorizeContinue)
	mux.HandleFunc("GET /oauth/end_session", h.endSession)
	mux.HandleFunc("POST /oauth/end_session", h.endSessionConfirm)
	return SecurityHeaders(h.d.Issuer, http.NewCrossOriginProtection().Handler(h.rateLimit(mux)))
}

// view is the data of a template.
type view struct {
	Title    string
	Error    string
	Token    string
	Email    string
	Name     string
	ReturnTo string
	UserName string
	// AuthRequest is the ID of the auth request of a login in a code flow.
	AuthRequest string
	// The fields of the second factor pages. Secret, URI, QR, and Codes are secrets.
	Recovery    bool
	Required    bool
	Done        bool
	TOTPOn      bool
	MFARequired bool
	CodesLeft   int
	Secret      string
	URI         string
	QR          template.URL
	Codes       []string
	// Next is the place to go after the setup, or empty.
	Next string
	// The fields of the passkey pages.
	PasskeyOn  bool
	UsePasskey bool
	Script     bool
	Passkeys   []passkeyRow
	// PasskeyCount is the number of stored passkeys of the user.
	PasskeyCount int
	// PasskeyLink is the link of the TOTP setup page to the passkey page.
	PasskeyLink string
	HasRecovery bool
	HasTOTP     bool
	// Notice is an information text.
	Notice string
	// The fields of the "what next" page.
	Apps        []queries.AppLink
	AppsError   string
	FactorError string
	// ShowFactor is true when the page shows the state of the second factor.
	ShowFactor bool
	// HasFactor is true when the user has a second factor.
	HasFactor bool
	// Providers are the links of the upstream logins. Federated is true when the
	// first factor of the pending login was an upstream login.
	Providers []providerLink
	Federated bool
	// ProviderName is the name of the provider of an upstream login.
	ProviderName string
	// The fields of the account page: the links, the providers that the user can
	// link, and the flag of a password.
	Links       []linkRow
	Linkable    []providerLink
	HasPassword bool
	// The fields of the page of a link: the provider, the flag of a local
	// factor, and the URL of the start.
	Provider string
	FactorOn bool
	StartURL string
	// PasskeyConfirm is true when the user can use a passkey as the local factor
	// of a link and of a link removal.
	PasskeyConfirm bool
}

// linkRow is a link of the user on the account page.
type linkRow struct {
	Provider string
	Name     string
	Email    string
	// Confirm are the upstream logins that can confirm the removal of a user
	// that has no local factor (P23).
	Confirm []providerLink
}

// pageCSP returns the policy of a page that can have the script of the
// passkeys, with one more origin in form-action.
func (h *Handler) pageCSP(formActionOrigin string) string {
	if h.passkeysOn() {
		return ContentSecurityPolicyWithScript(formActionOrigin)
	}
	if formActionOrigin == "" {
		return contentSecurityPolicy
	}
	return ContentSecurityPolicyWithFormAction(formActionOrigin)
}

func (h *Handler) render(w http.ResponseWriter, r *http.Request, status int, name string, v view) {
	if h.passkeysOn() && (name == "login" || name == "mfa") {
		// These pages can use the script. The policy of a page with an auth request
		// has it already.
		v.Script = name == "login" || v.UsePasskey
		v.PasskeyOn = name == "login"
		if w.Header().Get("Content-Security-Policy") == contentSecurityPolicy {
			w.Header().Set("Content-Security-Policy", ContentSecurityPolicyWithScript(""))
		}
	}
	var buf bytes.Buffer
	if err := h.tmpl.ExecuteTemplate(&buf, name, v); err != nil {
		h.log.ErrorContext(r.Context(), "render a page", "page", name, "error", err)
		http.Error(w, "Internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

func (h *Handler) stylesheet(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	_, _ = w.Write(h.css)
}

// message renders a page with a title and an error text.
func (h *Handler) message(w http.ResponseWriter, r *http.Request, status int, title, text string) {
	h.render(w, r, status, "message", view{Title: title, Error: text})
}

func (h *Handler) invalidLink(w http.ResponseWriter, r *http.Request) {
	h.message(w, r, http.StatusBadRequest, "Link not valid", "This link is not valid or it has expired.")
}

func (h *Handler) serverError(w http.ResponseWriter, r *http.Request, err error) {
	h.log.ErrorContext(r.Context(), "a page failed", "path", r.URL.Path, "error", err)
	h.message(w, r, http.StatusInternalServerError, "Error", "Something went wrong. Try again later.")
}

// parseForm reads the form of a POST request. It returns false after it wrote
// the error page.
func (h *Handler) parseForm(w http.ResponseWriter, r *http.Request) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	if err := r.ParseForm(); err != nil {
		h.message(w, r, http.StatusBadRequest, "Request not valid", "The request is not valid.")
		return false
	}
	return true
}

func (h *Handler) clientIP(r *http.Request) string {
	return clientip.FromRequest(r)
}

// setCookie sets the session cookie.
func (h *Handler) setCookie(w http.ResponseWriter, s commands.IssuedSession) {
	maxAge := int(s.ExpiresAt.Sub(h.now()).Seconds())
	if maxAge < 1 {
		maxAge = 1
	}
	http.SetCookie(w, &http.Cookie{
		Name: CookieName, Value: s.Token, Path: "/", MaxAge: maxAge,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
}

func clearCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name: CookieName, Value: "", Path: "/", MaxAge: -1,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
}

func cookieValue(r *http.Request) string {
	c, err := r.Cookie(CookieName)
	if err != nil {
		return ""
	}
	return c.Value
}

// formError maps the error of a password or account form to a text and a
// status. ok is false for an error that the form does not show.
func formError(err error) (text string, status int, ok bool) {
	switch {
	case errors.Is(err, domain.ErrPasswordTooShort), errors.Is(err, domain.ErrPasswordTooLong):
		return "The password must have 12 to 128 characters.", http.StatusBadRequest, true
	case errors.Is(err, domain.ErrInvalidEmail):
		return "Enter a valid email address.", http.StatusBadRequest, true
	case errors.Is(err, domain.ErrInvalidName):
		return "Enter a name of 1 to 200 characters.", http.StatusBadRequest, true
	case errors.Is(err, commands.ErrEmailTaken):
		return "This email is in use", http.StatusConflict, true
	case errors.Is(err, commands.ErrBusy):
		return "The service is busy. Try again.", http.StatusServiceUnavailable, true
	}
	return "", 0, false
}

const mismatchText = "The passwords are not the same."

// --- login ---

func (h *Handler) loginForm(w http.ResponseWriter, r *http.Request) {
	v := view{Title: "Log in"}
	if id := r.URL.Query().Get("authRequest"); id != "" {
		if !h.authRequestView(w, r, id, &v) {
			return
		}
	} else {
		v.ReturnTo, _ = domain.SafeReturnTo(r.URL.Query().Get("return_to"))
	}
	if r.URL.Query().Get("removed") == "1" {
		v.Notice = "The link is removed. Log in again."
	}
	prompt := ""
	if r.URL.Query().Get("prompt") == "login" {
		prompt = "login"
	}
	v.Providers = h.idpLinks(domain.FlowLogin, url.Values{"authRequest": {v.AuthRequest}, "return_to": {v.ReturnTo}, "prompt": {prompt}})
	h.render(w, r, http.StatusOK, "login", v)
}

// authRequestView sets the auth request of a login page and the CSP form-action
// of the response. It returns false after it wrote an error page. The login
// page of an auth request must let the browser follow the redirect to the
// redirect URI after the form, so its CSP form-action has the origin of that URI.
func (h *Handler) authRequestView(w http.ResponseWriter, r *http.Request, id string, v *view) bool {
	info, err := h.d.LookupAuthRequest.Execute(r.Context(), id)
	if errors.Is(err, commands.ErrAuthRequestGone) {
		h.message(w, r, http.StatusBadRequest, "Cannot log in", "This login request is not valid or it has expired. Go back to the application and start again.")
		return false
	}
	if err != nil {
		h.serverError(w, r, err)
		return false
	}
	v.AuthRequest = id
	w.Header().Set("Content-Security-Policy", h.pageCSP(info.FormActionOrigin))
	return true
}

func (h *Handler) login(w http.ResponseWriter, r *http.Request) {
	if !h.parseForm(w, r) {
		return
	}
	rt, _ := domain.SafeReturnTo(r.PostForm.Get("return_to"))
	authRequest := r.PostForm.Get("authRequest")
	email := r.PostForm.Get("email")
	issued, err := h.d.Login.Execute(r.Context(), commands.Login{
		Email: email, Password: r.PostForm.Get("password"),
		IP: h.clientIP(r), IPKey: clientip.Key(h.clientIP(r)),
		IPCoarseKey: clientip.CoarseKey(h.clientIP(r)), UserAgent: r.UserAgent(), PreviousToken: cookieValue(r),
		AuthRequest: authRequest, ReturnTo: rt,
	})
	v := view{Title: "Log in", Email: email, ReturnTo: rt}
	if err == nil {
		if issued.PendingToken != "" {
			// The password is the first factor. The session comes after the second.
			h.setMFACookie(w, issued)
			http.Redirect(w, r, "/login/mfa", http.StatusSeeOther)
			return
		}
		h.setCookie(w, issued)
		target := afterLogin(authRequest, rt)
		if issued.SetupRequired {
			target = setupPath(authRequest, rt)
		}
		// target is a fixed path, or a path that domain.SafeReturnTo accepted.
		http.Redirect(w, r, target, http.StatusSeeOther) //nolint:gosec // G710: see the line above.
		return
	}
	if authRequest != "" {
		// The failed login shows the page again with the same auth request and
		// the same CSP form-action.
		if !h.authRequestView(w, r, authRequest, &v) {
			return
		}
	}
	switch {
	case errors.Is(err, commands.ErrBadCredentials):
		v.Error = "Email or password is not correct"
		h.render(w, r, http.StatusUnauthorized, "login", v)
	case errors.Is(err, commands.ErrTooManyAttempts):
		v.Error = "Too many attempts. Try again later."
		h.render(w, r, http.StatusTooManyRequests, "login", v)
	case errors.Is(err, commands.ErrBusy):
		v.Error = "The service is busy. Try again."
		h.render(w, r, http.StatusServiceUnavailable, "login", v)
	case errors.Is(err, commands.ErrLimiterUnavailable), errors.Is(err, commands.ErrMFAUnavailable):
		v.Error = "The service is not available. Try again later."
		h.render(w, r, http.StatusServiceUnavailable, "login", v)
	default:
		h.serverError(w, r, err)
	}
}

// --- OAuth pages ---

func (h *Handler) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	out, err := h.d.Authorize.Execute(r.Context(), commands.Authorize{
		ResponseType: q.Get("response_type"), ClientID: q.Get("client_id"), RedirectURI: q.Get("redirect_uri"),
		Scope: q.Get("scope"), State: q.Get("state"), Nonce: q.Get("nonce"),
		CodeChallenge: q.Get("code_challenge"), CodeChallengeMethod: q.Get("code_challenge_method"),
		Prompt: q.Get("prompt"), MaxAge: q.Get("max_age"), HasMaxAge: q.Has("max_age"),
		SessionToken: cookieValue(r),
	})
	h.authorizeOutcome(w, r, out, err)
}

func (h *Handler) authorizeContinue(w http.ResponseWriter, r *http.Request) {
	out, err := h.d.Continue.Execute(r.Context(), commands.Continue{
		AuthRequestID: r.URL.Query().Get("authRequest"), SessionToken: cookieValue(r),
	})
	h.authorizeOutcome(w, r, out, err)
}

func (h *Handler) authorizeOutcome(w http.ResponseWriter, r *http.Request, out commands.AuthorizeOutcome, err error) {
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	switch out.Kind {
	case commands.AuthorizeRedirect:
		// The use case built the location from a registered redirect URI.
		http.Redirect(w, r, out.Location, http.StatusFound) //nolint:gosec // G710: see the line above.
	case commands.AuthorizeLogin:
		http.Redirect(w, r, "/login?authRequest="+url.QueryEscape(out.AuthRequestID), http.StatusFound)
	case commands.AuthorizeSetupMFA:
		http.Redirect(w, r, setupPath(out.AuthRequestID, ""), http.StatusFound)
	default:
		h.message(w, r, http.StatusBadRequest, "Cannot continue", out.Message)
	}
}

func (h *Handler) endSession(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	out, err := h.d.EndSession.Execute(r.Context(), commands.EndSession{
		IDTokenHint: q.Get("id_token_hint"), PostLogoutRedirectURI: q.Get("post_logout_redirect_uri"),
		State: q.Get("state"), SessionToken: cookieValue(r),
	})
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	if out.ClearCookie {
		clearCookie(w)
	}
	switch out.Kind {
	case commands.EndSessionRedirect:
		// The use case built the location from a registered post-logout URI.
		http.Redirect(w, r, out.Location, http.StatusFound) //nolint:gosec // G710: see the line above.
	case commands.EndSessionConfirm:
		h.render(w, r, http.StatusOK, "logout_confirm", view{Title: "Log out"})
	case commands.EndSessionLoggedOut:
		h.message(w, r, http.StatusOK, "You are logged out", "")
	default:
		h.message(w, r, http.StatusBadRequest, "Cannot log out", "The id_token_hint is not valid.")
	}
}

// endSessionConfirm does the logout of the confirmation form. The form has no
// field. The request body is ignored. The use case revokes the session of the
// cookie only.
func (h *Handler) endSessionConfirm(w http.ResponseWriter, r *http.Request) {
	if err := h.d.ConfirmEndSession.Execute(r.Context(), cookieValue(r)); err != nil {
		h.serverError(w, r, err)
		return
	}
	clearCookie(w)
	h.message(w, r, http.StatusOK, "You are logged out", "")
}

func (h *Handler) loginDone(w http.ResponseWriter, r *http.Request) {
	res, err := h.d.Session.Execute(r.Context(), queries.SessionFromCookie{Token: cookieValue(r)})
	if errors.Is(err, queries.ErrNoSession) {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	if err := h.d.Touch.Execute(r.Context(), commands.TouchSession{Session: res.Session}); err != nil {
		h.log.WarnContext(r.Context(), "touch the session", "error", err)
	}
	v := view{Title: "You are logged in", UserName: res.User.Name}
	v.Apps, v.AppsError = h.appLinks(r)
	h.doneFactor(r, res.User.ID, &v)
	h.render(w, r, http.StatusOK, "done", v)
}

// appLinks reads the app links. A failure gives the text of the error, because
// the login is complete and an error page gives the user no next step.
func (h *Handler) appLinks(r *http.Request) ([]queries.AppLink, string) {
	if h.d.AppLinks == nil {
		return nil, ""
	}
	apps, err := h.d.AppLinks.Execute(r.Context(), queries.AppLinks{})
	if err != nil {
		h.log.WarnContext(r.Context(), "read the app links", "error", err)
		return nil, "The app list is not available."
	}
	return apps, ""
}

// doneFactor sets the fields of the second factor of the "what next" page.
func (h *Handler) doneFactor(r *http.Request, userID string, v *view) {
	if h.d.MFA == nil {
		return
	}
	st, err := h.d.MFA.Status(r.Context(), userID)
	if err != nil {
		h.log.WarnContext(r.Context(), "read the MFA status", "error", err)
		v.FactorError = "The state of your second factor is not available."
		return
	}
	v.ShowFactor = true
	v.TOTPOn = st.State.HasTOTP
	v.MFARequired = st.Required
	v.PasskeyOn = h.passkeysOn()
	v.PasskeyCount = st.State.AcceptedPasskeys()
	// Unused recovery codes alone do not count: the page prints no text for them.
	v.HasFactor = v.TOTPOn || v.PasskeyCount > 0
}

func (h *Handler) logout(w http.ResponseWriter, r *http.Request) {
	token := cookieValue(r)
	if err := h.d.Logout.Execute(r.Context(), commands.Logout{Token: token}); err != nil {
		h.serverError(w, r, err)
		return
	}
	clearCookie(w)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// --- setup ---

func (h *Handler) setupForm(w http.ResponseWriter, r *http.Request) {
	h.tokenForm(w, r, domain.PurposeSetup, "setup", "First-admin setup")
}

func (h *Handler) inviteForm(w http.ResponseWriter, r *http.Request) {
	h.tokenForm(w, r, domain.PurposeInvite, "invite", "Accept your invite")
}

// tokenForm shows the form if the token can be used, and the error page if not.
func (h *Handler) tokenForm(w http.ResponseWriter, r *http.Request, purpose domain.TokenPurpose, page, title string) {
	token := TokenFromRequest(r)
	ok, err := h.d.CheckToken.Execute(r.Context(), queries.CheckOneTimeToken{Token: token, Purpose: purpose})
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	if !ok {
		h.invalidLink(w, r)
		return
	}
	v := view{Title: title, Token: token}
	if purpose == domain.PurposeInvite {
		v.Providers = h.idpLinks(domain.FlowInvite, url.Values{"token": {token}})
	}
	h.render(w, r, http.StatusOK, page, v)
}

func (h *Handler) setup(w http.ResponseWriter, r *http.Request) {
	if !h.parseForm(w, r) {
		return
	}
	token := r.PostForm.Get("token")
	v := view{Title: "First-admin setup", Token: token, Email: r.PostForm.Get("email"), Name: r.PostForm.Get("name")}
	if r.PostForm.Get("password") != r.PostForm.Get("password2") {
		v.Error = mismatchText
		h.render(w, r, http.StatusBadRequest, "setup", v)
		return
	}
	issued, err := h.d.Setup.Execute(r.Context(), commands.CompleteSetup{
		Token: token, Email: v.Email, Name: v.Name, Password: r.PostForm.Get("password"),
		UserAgent: r.UserAgent(), IP: h.clientIP(r),
	})
	h.finishToken(w, r, "setup", v, issued, err)
}

func (h *Handler) invite(w http.ResponseWriter, r *http.Request) {
	if !h.parseForm(w, r) {
		return
	}
	token := r.PostForm.Get("token")
	v := view{Title: "Accept your invite", Token: token}
	if r.PostForm.Get("password") != r.PostForm.Get("password2") {
		v.Error = mismatchText
		h.render(w, r, http.StatusBadRequest, "invite", v)
		return
	}
	issued, err := h.d.Invite.Execute(r.Context(), commands.AcceptInvite{
		Token: token, Password: r.PostForm.Get("password"), UserAgent: r.UserAgent(), IP: h.clientIP(r),
	})
	h.finishToken(w, r, "invite", v, issued, err)
}

// finishToken sets the cookie and redirects after a setup or an invite, or it
// shows the error.
func (h *Handler) finishToken(w http.ResponseWriter, r *http.Request, page string, v view, issued commands.IssuedSession, err error) {
	if err == nil {
		h.setCookie(w, issued)
		http.Redirect(w, r, h.setupTarget(r, issued.UserID, "/login/done"), http.StatusSeeOther)
		return
	}
	if errors.Is(err, commands.ErrTokenInvalid) {
		h.invalidLink(w, r)
		return
	}
	if text, status, ok := formError(err); ok {
		v.Error = text
		h.render(w, r, status, page, v)
		return
	}
	h.serverError(w, r, err)
}

// sessionContext returns the context of the request with the user of the
// account session as the authenticated principal. A handler calls it only
// after it checked the session. The audit writer takes the actor of an entry
// from this principal.
func sessionContext(r *http.Request, userID string) context.Context {
	return auth.ContextWithPrincipal(r.Context(), auth.Principal{ID: userID, Type: auth.PrincipalUser})
}

// favicon serves the one icon of the service. It is an SVG with no script. The
// same bytes answer GET /favicon.ico, so no binary icon file is necessary.
func (h *Handler) favicon(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "image/svg+xml")
	w.Header().Set("Cache-Control", "public, max-age=86400")
	_, _ = w.Write(h.icon)
}
