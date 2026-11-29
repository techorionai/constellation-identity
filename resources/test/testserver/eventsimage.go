package testserver

import (
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"testing"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/network"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

// EventsImage is the image of the events service that the tests run. The tag
// is the release v0.3.1. The digest is the digest of the image index.
const (
	EventsImage       = "ghcr.io/techorionai/constellation-events:0.3.1"
	EventsImageDigest = "sha256:2f3f9167e2f90d260bfa835ea672d39e3bc2e7f8da96bf84277a5393e11a99c3"
)

// hostName is the name of the host of the test process in a container. The
// testcontainers library makes the ports of HostAccessPorts reachable with it.
const hostName = "host.testcontainers.internal"

// EventsContainer is a running container of the events image.
type EventsContainer struct {
	// URL is the URL of the API on the host.
	URL string
	// Container is the container.
	Container testcontainers.Container
}

// EventsHostPort returns a free port for the API of the events container. A
// test gives the URL http://127.0.0.1:<port> to the identity server with
// WithEventsURL before the events container exists. The identity server starts
// first, because the events service needs identity at its start.
func EventsHostPort(t testing.TB) int {
	t.Helper()
	port, err := freePort()
	if err != nil {
		t.Fatalf("testserver: free port: %v", err)
	}
	return port
}

// StartEventsImage starts a container of the events image for the identity
// server. The API of the container is on the host port apiPort. The container
// reaches the identity server, PostgreSQL, and Valkey through the host. The
// client events is the client of the events service. It must be in the clients
// file of the identity server. It waits until /readyz of the container is 200.
func (s *Server) StartEventsImage(t testing.TB, apiPort int, client ServiceClient) *EventsContainer {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	idURL, err := url.Parse(s.PublicURL)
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
	hostPorts := make([]int, 0, 3)
	for _, p := range []string{idURL.Port(), pgPort, vkPort} {
		n, err := strconv.Atoi(p)
		if err != nil {
			t.Fatal(err)
		}
		hostPorts = append(hostPorts, n)
	}
	identity := "http://" + net.JoinHostPort(hostName, idURL.Port())

	req := testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{
			Image:        EventsImage,
			ExposedPorts: []string{"8080/tcp", "9090/tcp"},
			HostConfigModifier: func(hc *container.HostConfig) {
				hc.PortBindings = network.PortMap{network.MustParsePort("8080/tcp"): []network.PortBinding{
					{HostIP: netip.MustParseAddr("127.0.0.1"), HostPort: strconv.Itoa(apiPort)},
				}}
			},
			HostAccessPorts: hostPorts,
			WaitingFor:      wait.ForHTTP("/readyz").WithPort("9090/tcp").WithStartupTimeout(3 * time.Minute),
			AlwaysPullImage: false,
			Env: map[string]string{ //nolint:gosec // Throwaway passwords of test containers.
				"EVENTS_DATABASE__URL":                 pgURL.String(),
				"EVENTS_DATABASE__NAME":                dbName,
				"EVENTS_VALKEY__ADDRESS":               net.JoinHostPort(hostName, vkPort),
				"EVENTS_VALKEY__PASSWORD":              string(s.Env.VK.AdminPassword()),
				"EVENTS_VALKEY__KEY_PREFIX":            "events",
				"EVENTS_AUTH__ISSUER":                  s.Config.Issuer,
				"EVENTS_AUTH__JWKS_URL":                identity + "/.well-known/jwks.json",
				"EVENTS_AUTH__ALLOW_INSECURE_HTTP":     "true",
				"EVENTS_CLIENT__ID":                    client.ID,
				"EVENTS_CLIENT__KEY_ID":                client.KID,
				"EVENTS_CLIENT__PRIVATE_KEY":           client.PEM(t),
				"EVENTS_CLIENT__ISSUER":                s.Config.Issuer,
				"EVENTS_CLIENT__TOKEN_URL":             identity + "/oauth/token",
				"EVENTS_CLIENT__ALLOW_INSECURE_HTTP":   "true",
				"EVENTS_IDENTITY__URL":                 identity,
				"EVENTS_IDENTITY__ALLOW_INSECURE_HTTP": "true",
				"EVENTS_SECRETS__MASTER_KEY":           base64.StdEncoding.EncodeToString(make([]byte, 32)),
				"EVENTS_SECRETS__MASTER_KEY_ID":        "test",
			},
		},
		Started: true,
	}
	c, err := testcontainers.GenericContainer(ctx, req)
	if c != nil {
		t.Cleanup(func() { _ = testcontainers.TerminateContainer(c) })
	}
	if err != nil {
		t.Fatalf("testserver: start the events image: %v", err)
	}
	return &EventsContainer{URL: fmt.Sprintf("http://127.0.0.1:%d", apiPort), Container: c}
}
