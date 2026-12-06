//go:build integration

package main

import (
	"bytes"
	"context"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/techorionai/constellation-identity/internal/config"
	"github.com/techorionai/constellation-identity/resources/test/testserver"
)

const inviteFrom = "identity@example.com"

var inviteLinkPattern = regexp.MustCompile(`https?://\S+/invite\?token=[A-Za-z0-9_%.\-]+`)

// setEnvFromConfig sets the environment variables that config.Load reads, from
// the config of a running test server. The command and the server then have the
// same issuer, so the tokens of the command pass the test email service.
func setEnvFromConfig(t *testing.T, cfg config.Config) {
	t.Helper()
	t.Setenv("IDENTITY_ISSUER", cfg.Issuer)
	t.Setenv("IDENTITY_DATABASE__URL", string(cfg.Database.URL))
	t.Setenv("IDENTITY_DATABASE__NAME", cfg.Database.Database)
	t.Setenv("IDENTITY_VALKEY__ADDRESS", cfg.Valkey.Address)
	t.Setenv("IDENTITY_VALKEY__USERNAME", cfg.Valkey.Username)
	t.Setenv("IDENTITY_VALKEY__PASSWORD", string(cfg.Valkey.Password))
	t.Setenv("IDENTITY_VALKEY__KEY_PREFIX", cfg.Valkey.KeyPrefix)
	t.Setenv("IDENTITY_SECRETS__MASTER_KEY", string(cfg.Secrets.MasterKey))
	t.Setenv("IDENTITY_SECRETS__MASTER_KEY_ID", cfg.Secrets.MasterKeyID)
	t.Setenv("IDENTITY_EVENTS__URL", cfg.Events.URL)
	t.Setenv("IDENTITY_EVENTS__ALLOW_INSECURE_HTTP", "true")
}

// newInviteEnv starts a server with the first admin and the app testapp. The
// command uses the same database and the same issuer.
func newInviteEnv(t *testing.T, env *testserver.Env, extra ...testserver.ServiceClient) *rolesEnv {
	t.Helper()
	db := env.NewDB(t)
	client := testserver.NewServiceClient(t, "testapp", "testapp")
	publics := []testserver.PublicClient{{ID: "testapp-ui", App: "testapp", RedirectURIs: []string{rolesRedirect}}}
	srv := env.Start(t, testserver.WithDB(db), testserver.WithPublicClients(t, publics, append([]testserver.ServiceClient{client}, extra...)...))
	setEnvFromConfig(t, srv.Config)
	code, out, errOut := cli("setup-link")
	if code != 0 {
		t.Fatalf("setup-link: exit code = %d, stderr = %s", code, errOut)
	}
	resp, _ := srv.NewWeb().PostForm(t, "/setup", url.Values{
		"token": {testserver.TokenOf(t, out)}, "email": {rolesAdminEmail}, "name": {"Admin"},
		"password": {rolesAdminPassword}, "password2": {rolesAdminPassword},
	})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("setup: status = %d", resp.StatusCode)
	}
	e := &rolesEnv{srv: srv, client: client}
	e.publish(t, []string{"agent", "admin"})
	return e
}

// useEmailService points the command at a test email service.
func useEmailService(t *testing.T, url string) {
	t.Helper()
	t.Setenv("IDENTITY_EMAIL__URL", url)
	t.Setenv("IDENTITY_EMAIL__ALLOW_INSECURE_HTTP", "true")
	t.Setenv("IDENTITY_EMAIL__FROM", inviteFrom)
	t.Setenv("IDENTITY_EMAIL__FROM_NAME", "Constellation")
}

// linkOf returns the invite link in the text of a send.
func linkOf(t *testing.T, send testserver.EmailSend) string {
	t.Helper()
	content, _ := send.Body["content"].(map[string]any)
	text, _ := content["text"].(string)
	link := inviteLinkPattern.FindString(text)
	if link == "" {
		t.Fatalf("the text has no invite link: %q", text)
	}
	return link
}

func inviteLinkWorks(t *testing.T, e *rolesEnv, link string) bool {
	t.Helper()
	resp, _ := e.srv.NewWeb().Get(t, "/invite?token="+testserver.TokenOf(t, link))
	return resp.StatusCode == http.StatusOK
}

const (
	userCount  = `SELECT count(*) FROM users WHERE email = $1`
	tokenCount = `SELECT count(*) FROM one_time_tokens t JOIN users u ON u.id = t.user_id WHERE u.email = $1 AND t.purpose = 'invite' AND t.used_at IS NULL` //nolint:gosec // G101: A SQL text, not a credential.
)

// Issue43 I1, I2, I3, I4, I5, I6, I7, I8, I10, I11: the command invite with the
// test email service.
func TestIssue43_InviteCommand(t *testing.T) {
	env := testserver.NewEnv(t)

	t.Run("I1 I2 new user, then a new link", func(t *testing.T) {
		e := newInviteEnv(t, env)
		mail := e.srv.NewEmailService(t)
		useEmailService(t, mail.Server.URL)

		// I1
		code, out, errOut := cli("invite", "New@Example.com", "testapp:agent")
		if code != 0 || out != "invited" {
			t.Fatalf("I1: exit = %d, stdout = %q, stderr = %q", code, out, errOut)
		}
		if e.count(t, userCount+` AND status = 'invited'`, "new@example.com") != 1 {
			t.Fatal("I1: no invited user")
		}
		if e.count(t, roleRows, "new@example.com", "testapp", "agent") != 1 {
			t.Fatal("I1: no role row")
		}
		sends := mail.Sends()
		if len(sends) != 1 {
			t.Fatalf("I1: sends = %d", len(sends))
		}
		s := sends[0]
		if s.Body["from"] != inviteFrom || s.Body["fromName"] != "Constellation" || s.IdempotencyKey == "" ||
			s.Claims["app"] != "identity" || s.Claims["aud"] != "email" || len(s.Scopes) != 1 || s.Scopes[0] != "email:message:send" {
			t.Fatalf("I1: send = %+v", s)
		}
		if to, _ := s.Body["to"].([]any); len(to) != 1 || to[0] != "new@example.com" {
			t.Fatalf("I1: to = %v", s.Body["to"])
		}
		first := linkOf(t, s)
		if !strings.HasPrefix(first, e.srv.Config.Issuer+"/invite?token=") || !inviteLinkWorks(t, e, first) {
			t.Fatalf("I1: link = %q", first)
		}
		for _, text := range []string{errOut, out} {
			if strings.Contains(text, testserver.TokenOf(t, first)) {
				t.Fatal("I1: the link is in the output")
			}
		}
		for _, action := range []string{"identity:user:create", "identity:invite:create", "identity:user_role:assign"} {
			var found int
			for _, en := range e.outbox(t, action) {
				if en.Data.Details["origin"] == "cli" && en.Actor == "identity" {
					found++
				}
			}
			if found < 1 || (action != "identity:user_role:assign" && found != 1) {
				t.Fatalf("I1: entries %s with origin cli = %d", action, found)
			}
		}
		var emailTokens int
		for _, en := range e.outbox(t, "identity:token:issue") {
			if en.Data.Details["audience"] == "email" && en.Data.Details["grant"] == "internal" {
				emailTokens++
			}
		}
		if emailTokens != 1 {
			t.Fatalf("I1: token issue entries for email = %d", emailTokens)
		}
		for _, tok := range mail.Tokens() {
			if strings.Contains(errOut, tok) {
				t.Fatal("I1: a token is in stderr")
			}
		}

		// I2
		code, out, errOut = cli("invite", "new@example.com", "testapp:agent")
		if code != 0 || out != "invited again" {
			t.Fatalf("I2: exit = %d, stdout = %q, stderr = %q", code, out, errOut)
		}
		sends = mail.Sends()
		if len(sends) != 2 || sends[0].IdempotencyKey == sends[1].IdempotencyKey {
			t.Fatalf("I2: sends = %d", len(sends))
		}
		if strings.Contains(errOut, "--name is ignored") {
			t.Fatalf("I2: note without --name: %q", errOut)
		}
		second := linkOf(t, sends[1])
		if inviteLinkWorks(t, e, first) || !inviteLinkWorks(t, e, second) {
			t.Fatal("I2: the first link must fail and the second link must work")
		}
		if e.count(t, tokenCount, "new@example.com") != 1 {
			t.Fatal("I2: more than one unused invite")
		}
		if e.count(t, roleRows, "new@example.com", "testapp", "agent") != 1 {
			t.Fatal("I2: the role row count changed")
		}
		code, out, errOut = cli("invite", "--name", "Other", "new@example.com")
		if code != 0 || out != "invited again" || !strings.Contains(errOut, "--name is ignored") {
			t.Fatalf("R3: exit = %d, stdout = %q, stderr = %q", code, out, errOut)
		}
		// The token for the email service is kept in the process of one run only.
		// Each run makes its own token and its own entry.
	})

	t.Run("I3 active user", func(t *testing.T) {
		e := newInviteEnv(t, env)
		mail := e.srv.NewEmailService(t)
		useEmailService(t, mail.Server.URL)
		code, out, errOut := cli("invite", rolesAdminEmail, "testapp:agent")
		if code != 1 || out != "" || !strings.Contains(errOut, "assign-role") || len(mail.Sends()) != 0 {
			t.Fatalf("I3: exit = %d, stdout = %q, stderr = %q, sends = %d", code, out, errOut, len(mail.Sends()))
		}
		if e.count(t, roleRows, rolesAdminEmail, "testapp", "agent") != 0 || e.count(t, tokenCount, rolesAdminEmail) != 0 {
			t.Fatal("I3: data changed")
		}
	})

	t.Run("I4 unknown role", func(t *testing.T) {
		e := newInviteEnv(t, env)
		mail := e.srv.NewEmailService(t)
		useEmailService(t, mail.Server.URL)
		code, out, errOut := cli("invite", "new@example.com", "testapp:nope")
		if code != 1 || out != "" || !strings.Contains(errOut, "not in a published manifest") || len(mail.Sends()) != 0 {
			t.Fatalf("I4: exit = %d, stdout = %q, stderr = %q", code, out, errOut)
		}
		if e.count(t, userCount, "new@example.com") != 0 {
			t.Fatal("I4: a user exists")
		}
	})

	t.Run("I5 sender not allowed, then retry", func(t *testing.T) {
		e := newInviteEnv(t, env)
		mail := e.srv.NewEmailService(t)
		useEmailService(t, mail.Server.URL)
		mail.Answer(http.StatusUnprocessableEntity, `{"code":"sender_not_allowed"}`)
		code, out, errOut := cli("invite", "new@example.com")
		if code != 1 || out != "" || !strings.Contains(errOut, "sender rule for the app identity and the address "+inviteFrom) {
			t.Fatalf("I5: exit = %d, stdout = %q, stderr = %q", code, out, errOut)
		}
		if e.count(t, userCount, "new@example.com") != 1 || e.count(t, tokenCount, "new@example.com") != 1 {
			t.Fatal("I5: the user and the invite must stay")
		}
		if link := linkOf(t, mail.Sends()[0]); strings.Contains(errOut, testserver.TokenOf(t, link)) {
			t.Fatal("I5: the link is in stderr")
		}
		mail.Reset()
		code, out, errOut = cli("invite", "new@example.com")
		if code != 0 || out != "invited again" {
			t.Fatalf("I5: re-run: exit = %d, stdout = %q, stderr = %q", code, out, errOut)
		}
	})

	t.Run("I6 suppressed", func(t *testing.T) {
		e := newInviteEnv(t, env)
		mail := e.srv.NewEmailService(t)
		useEmailService(t, mail.Server.URL)
		mail.Suppressed()
		code, out, errOut := cli("invite", "new@example.com")
		if code != 1 || out != "" || !strings.Contains(errOut, "suppression list") {
			t.Fatalf("I6: exit = %d, stdout = %q, stderr = %q", code, out, errOut)
		}
		if e.count(t, userCount, "new@example.com") != 1 {
			t.Fatal("I6: the user must stay")
		}
	})

	t.Run("I7 print link", func(t *testing.T) {
		e := newInviteEnv(t, env)
		t.Setenv("IDENTITY_EMAIL__URL", "")
		code, out, errOut := cli("invite", "--print-link", "new@example.com", "testapp:agent")
		if code != 0 || strings.Contains(out, "\n") || !strings.HasPrefix(out, e.srv.Config.Issuer+"/invite?token=") {
			t.Fatalf("I7: exit = %d, stdout = %q, stderr = %q", code, out, errOut)
		}
		if strings.Contains(errOut, testserver.TokenOf(t, out)) || !inviteLinkWorks(t, e, out) {
			t.Fatal("I7: the token is in stderr, or the link does not work")
		}
		if e.count(t, roleRows, "new@example.com", "testapp", "agent") != 1 {
			t.Fatal("I7: no role row")
		}
		// The flag can follow the arguments.
		code, out, _ = cli("invite", "new@example.com", "--print-link")
		if code != 0 || !strings.Contains(out, "/invite?token=") {
			t.Fatalf("I7: flag after the arguments: exit = %d, stdout = %q", code, out)
		}
	})

	t.Run("I8 no email URL", func(t *testing.T) {
		e := newInviteEnv(t, env)
		t.Setenv("IDENTITY_EMAIL__URL", "")
		code, out, errOut := cli("invite", "new@example.com")
		if code != 1 || out != "" || !strings.Contains(errOut, "IDENTITY_EMAIL__URL") {
			t.Fatalf("I8: exit = %d, stdout = %q, stderr = %q", code, out, errOut)
		}
		if e.count(t, userCount, "new@example.com") != 0 {
			t.Fatal("I8: a user exists")
		}
	})

	t.Run("I10 no active signing key", func(t *testing.T) {
		e := newInviteEnv(t, env)
		mail := e.srv.NewEmailService(t)
		useEmailService(t, mail.Server.URL)
		if _, err := e.srv.Pool(t).Exec(context.Background(), `UPDATE signing_keys SET state = 'retired', retired_at = now()`); err != nil {
			t.Fatal(err)
		}
		code, out, errOut := cli("invite", "new@example.com")
		if code != 1 || out != "" || !strings.Contains(errOut, "Start the identity service one time first") || len(mail.Sends()) != 0 {
			t.Fatalf("I10: exit = %d, stdout = %q, stderr = %q", code, out, errOut)
		}
		if e.count(t, userCount, "new@example.com") != 0 {
			t.Fatal("I10: a user exists")
		}
		// With --print-link the command needs no key.
		code, out, errOut = cli("invite", "--print-link", "new@example.com")
		if code != 0 || !strings.Contains(out, "/invite?token=") {
			t.Fatalf("I10: print-link: exit = %d, stdout = %q, stderr = %q", code, out, errOut)
		}
	})

	t.Run("I11 role identity:user", func(t *testing.T) {
		e := newInviteEnv(t, env)
		mail := e.srv.NewEmailService(t)
		useEmailService(t, mail.Server.URL)
		code, out, errOut := cli("invite", "new@example.com", "identity:user")
		if code != 0 || out != "invited" || len(mail.Sends()) != 1 {
			t.Fatalf("I11: exit = %d, stdout = %q, stderr = %q", code, out, errOut)
		}
		if n := e.count(t, `SELECT count(*) FROM user_roles ur JOIN users u ON u.id = ur.user_id WHERE u.email = $1`, "new@example.com"); n != 0 {
			t.Fatalf("I11: role rows = %d", n)
		}
	})
}

// Issue43 I9: the command with the real email service and Mailpit. The email
// service checks the token of the internal token source (signature, audience,
// scope, app) and the sender rule of the app identity.
func TestIssue43_I9_RealEmailService(t *testing.T) {
	env := testserver.NewEnv(t)
	// The email service registers its event types with the events service. Its
	// token for the audience events needs the role events:producer, so the test
	// publishes a manifest of the app events with this role.
	emailClient := testserver.NewServiceClient(t, "email", "email", "events:producer")
	eventsClient := testserver.NewServiceClient(t, "events", "events")
	e := newInviteEnv(t, env, emailClient, eventsClient)
	publishEventsRole(t, e, eventsClient)
	mailpit := testserver.StartMailpit(t)
	apiPort := testserver.EmailHostPort(t)
	svc := e.srv.StartEmailImage(t, apiPort, emailClient, mailpit)
	svc.MakeSenderRule(t, "identity", inviteFrom)
	useEmailService(t, svc.URL)

	var out, errOut bytes.Buffer
	if code := run([]string{"invite", "new@example.com"}, &out, &errOut); code != 0 || strings.TrimSpace(out.String()) != "invited" {
		t.Fatalf("I9: exit = %d, stdout = %q, stderr = %q", code, out.String(), errOut.String())
	}
	deadline := time.Now().Add(90 * time.Second)
	var msgs []testserver.MailpitMessage
	for time.Now().Before(deadline) {
		if msgs = mailpit.Messages(t); len(msgs) > 0 {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if len(msgs) != 1 {
		t.Fatalf("I9: messages = %d, stderr = %s", len(msgs), errOut.String())
	}
	m := msgs[0]
	if len(m.To) != 1 || m.To[0] != "new@example.com" || m.From != inviteFrom {
		t.Fatalf("I9: message = %+v", m)
	}
	link := inviteLinkPattern.FindString(m.Text)
	if link == "" || !inviteLinkWorks(t, e, link) {
		t.Fatalf("I9: the text has no working invite link: %q", m.Text)
	}
}

// publishEventsRole publishes the manifest of the app events with the role
// producer.
func publishEventsRole(t *testing.T, e *rolesEnv, events testserver.ServiceClient) {
	t.Helper()
	body := `{"app":"events","permissions":[{"key":"events:event_type:register","description":"Register event types"}],` +
		`"defaultRoles":[{"key":"producer","name":"Producer","description":"Registers event types","permissions":["events:event_type:register"]}]}`
	tok, err := e.srv.TokenSource(t, events).Token(context.Background(), "identity", "identity:manifest:publish")
	if err != nil {
		t.Fatal(err)
	}
	resp, b := e.srv.Do(t, http.MethodPut, "/v1/permission-manifests/events", tok, body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("publish events: status = %d, body = %s", resp.StatusCode, b)
	}
}
