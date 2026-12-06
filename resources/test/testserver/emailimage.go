package testserver

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/network"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

// The image of the email service that the tests run. The tag is the release
// v0.7.0. The digest is the digest of the image index. The image of Mailpit is
// the SMTP target of the email service.
const (
	EmailImage       = "ghcr.io/techorionai/constellation-email:0.7.0"
	EmailImageDigest = "sha256:478565161b4260e80f37ee2075f26ca19fbb5ab992c6baec085c9783c5318bae"
	MailpitImage     = "axllent/mailpit:v1.34.0"
)

// MailpitContainer is a running Mailpit container. It accepts all SMTP mail and
// gives it back through its API.
type MailpitContainer struct {
	// SMTPPort and APIPort are the ports on the host.
	SMTPPort, APIPort int
	Container         testcontainers.Container
}

// StartMailpit starts a Mailpit container.
func StartMailpit(t testing.TB) *MailpitContainer {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	smtp, err := freePort()
	if err != nil {
		t.Fatal(err)
	}
	api, err := freePort()
	if err != nil {
		t.Fatal(err)
	}
	c, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{
			Image:        MailpitImage,
			ExposedPorts: []string{"1025/tcp", "8025/tcp"},
			HostConfigModifier: func(hc *container.HostConfig) {
				lo := netip.MustParseAddr("127.0.0.1")
				hc.PortBindings = network.PortMap{
					network.MustParsePort("1025/tcp"): []network.PortBinding{{HostIP: lo, HostPort: strconv.Itoa(smtp)}},
					network.MustParsePort("8025/tcp"): []network.PortBinding{{HostIP: lo, HostPort: strconv.Itoa(api)}},
				}
			},
			WaitingFor: wait.ForHTTP("/readyz").WithPort("8025/tcp").WithStartupTimeout(2 * time.Minute),
		},
		Started: true,
	})
	if c != nil {
		t.Cleanup(func() { _ = testcontainers.TerminateContainer(c) })
	}
	if err != nil {
		t.Fatalf("testserver: start Mailpit: %v", err)
	}
	return &MailpitContainer{SMTPPort: smtp, APIPort: api, Container: c}
}

// MailpitMessage is a message that Mailpit got.
type MailpitMessage struct {
	From, Subject, Text, HTML string
	To                        []string
}

// Messages returns the messages that Mailpit got, with the text and the HTML.
func (m *MailpitContainer) Messages(t testing.TB) []MailpitMessage {
	t.Helper()
	base := fmt.Sprintf("http://127.0.0.1:%d/api/v1", m.APIPort)
	var list struct {
		Messages []struct {
			ID string `json:"ID"`
		} `json:"messages"`
	}
	getJSON(t, base+"/messages", &list)
	var out []MailpitMessage
	for _, it := range list.Messages {
		var d struct {
			From    struct{ Address string }
			To      []struct{ Address string }
			Subject string
			Text    string
			HTML    string
		}
		getJSON(t, base+"/message/"+it.ID, &d)
		msg := MailpitMessage{From: d.From.Address, Subject: d.Subject, Text: d.Text, HTML: d.HTML}
		for _, a := range d.To {
			msg.To = append(msg.To, a.Address)
		}
		out = append(out, msg)
	}
	return out
}

func getJSON(t testing.TB, u string, v any) {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, u, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("testserver: GET %s: %v", u, err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatalf("testserver: GET %s: %v: %s", u, err, b)
	}
}

// EmailContainer is a running container of the email image.
type EmailContainer struct {
	// URL is the URL of the API on the host.
	URL string
	// Container is the container.
	Container testcontainers.Container
}

// MakeSenderRule makes a sender rule for the address with the CLI of the email
// image. It fails the test if the command fails.
func (c *EmailContainer) MakeSenderRule(t testing.TB, app, address string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	code, r, err := c.Container.Exec(ctx, []string{"/email", "sender-rules", "create", "--app", app, "--kind", "address", "--value", address})
	if err != nil {
		t.Fatalf("testserver: sender-rules create: %v", err)
	}
	out, _ := io.ReadAll(r)
	if code != 0 {
		t.Fatalf("testserver: sender-rules create: exit %d: %s", code, out)
	}
}

// StartEmailImage starts a container of the email image for the identity
// server. The API of the container is on the host port apiPort. The container
// reaches the identity server, the test events service of the server, PostgreSQL,
// Valkey, and Mailpit through the host. The client is the service client of the
// email service. It must be in the clients file of the identity server. The
// email service sends with SMTP to Mailpit. It waits until /readyz of the
// container is 200.
func (s *Server) StartEmailImage(t testing.TB, apiPort int, client ServiceClient, mail *MailpitContainer) *EmailContainer {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	idURL, err := url.Parse(s.PublicURL)
	if err != nil {
		t.Fatal(err)
	}
	if s.Events == nil {
		t.Fatal("testserver: the email image needs the test events service of the server")
	}
	evURL, err := url.Parse(s.Events.Server.URL)
	if err != nil {
		t.Fatal(err)
	}
	dbURL, dbName := s.Env.PG.NewDatabase(t)
	pgURL, err := url.Parse(string(dbURL))
	if err != nil {
		t.Fatal(err)
	}
	pgPort := pgURL.Port()
	pgURL.Host = net.JoinHostPort(hostName, pgPort)
	_, vkPort, err := net.SplitHostPort(s.Env.VK.Address())
	if err != nil {
		t.Fatal(err)
	}
	hostPorts := make([]int, 0, 5)
	for _, p := range []string{idURL.Port(), evURL.Port(), pgPort, vkPort, strconv.Itoa(mail.SMTPPort)} {
		n, err := strconv.Atoi(p)
		if err != nil {
			t.Fatal(err)
		}
		hostPorts = append(hostPorts, n)
	}
	identity := "http://" + net.JoinHostPort(hostName, idURL.Port())
	events := "http://" + net.JoinHostPort(hostName, evURL.Port())

	req := testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{
			Image:        EmailImage,
			ExposedPorts: []string{"8080/tcp", "9090/tcp"},
			HostConfigModifier: func(hc *container.HostConfig) {
				hc.PortBindings = network.PortMap{network.MustParsePort("8080/tcp"): []network.PortBinding{
					{HostIP: netip.MustParseAddr("127.0.0.1"), HostPort: strconv.Itoa(apiPort)},
				}}
			},
			HostAccessPorts: hostPorts,
			WaitingFor:      wait.ForHTTP("/readyz").WithPort("9090/tcp").WithStartupTimeout(3 * time.Minute),
			Env: map[string]string{ //nolint:gosec // Throwaway passwords of test containers.
				"EMAIL_DATABASE__URL":                         pgURL.String(),
				"EMAIL_DATABASE__NAME":                        dbName,
				"EMAIL_DATABASE__MAX_CONNS":                   "15",
				"EMAIL_VALKEY__ADDRESS":                       net.JoinHostPort(hostName, vkPort),
				"EMAIL_VALKEY__PASSWORD":                      string(s.Env.VK.AdminPassword()),
				"EMAIL_VALKEY__KEY_PREFIX":                    "email",
				"EMAIL_AUTH__ISSUER":                          s.Config.Issuer,
				"EMAIL_AUTH__JWKS_URL":                        identity + "/.well-known/jwks.json",
				"EMAIL_AUTH__ALLOW_INSECURE_HTTP":             "true",
				"EMAIL_AUTH__INTROSPECT__ISSUER":              s.Config.Issuer,
				"EMAIL_AUTH__INTROSPECT__URL":                 identity + "/oauth/introspect",
				"EMAIL_AUTH__INTROSPECT__ALLOW_INSECURE_HTTP": "true",
				"EMAIL_CLIENT__ID":                            client.ID,
				"EMAIL_CLIENT__KEY_ID":                        client.KID,
				"EMAIL_CLIENT__PRIVATE_KEY":                   client.PEM(t),
				"EMAIL_CLIENT__ISSUER":                        s.Config.Issuer,
				"EMAIL_CLIENT__TOKEN_URL":                     identity + "/oauth/token",
				"EMAIL_CLIENT__ALLOW_INSECURE_HTTP":           "true",
				"EMAIL_IDENTITY__URL":                         identity,
				"EMAIL_IDENTITY__ALLOW_INSECURE_HTTP":         "true",
				"EMAIL_EVENTS__URL":                           events,
				"EMAIL_EVENTS__ALLOW_INSECURE_HTTP":           "true",
				"EMAIL_PROVIDER":                              "smtp",
				"EMAIL_SMTP__HOST":                            hostName,
				"EMAIL_SMTP__PORT":                            strconv.Itoa(mail.SMTPPort),
				"EMAIL_SMTP__TLS":                             "none",
				"EMAIL_SMTP__ALLOW_INSECURE":                  "true",
				"EMAIL_WORKER__POLL_INTERVAL":                 "100ms",
				"EMAIL_SECRETS__MASTER_KEY":                   base64.StdEncoding.EncodeToString(make([]byte, 32)),
				"EMAIL_SECRETS__MASTER_KEY_ID":                "test",
			},
		},
		Started: true,
	}
	c, err := testcontainers.GenericContainer(ctx, req)
	if c != nil {
		t.Cleanup(func() { _ = testcontainers.TerminateContainer(c) })
	}
	if err != nil {
		var logs string
		if c != nil {
			if r, lerr := c.Logs(ctx); lerr == nil {
				b, _ := io.ReadAll(io.LimitReader(r, 8<<10))
				logs = strings.TrimSpace(string(b))
			}
		}
		t.Fatalf("testserver: start the email image: %v\n%s", err, logs)
	}
	return &EmailContainer{URL: fmt.Sprintf("http://127.0.0.1:%d", apiPort), Container: c}
}

// EmailHostPort returns a free port for the API of the email container. A test
// gives the URL http://127.0.0.1:<port> to the command with the variable
// IDENTITY_EMAIL__URL.
func EmailHostPort(t testing.TB) int {
	t.Helper()
	port, err := freePort()
	if err != nil {
		t.Fatalf("testserver: free port: %v", err)
	}
	return port
}
