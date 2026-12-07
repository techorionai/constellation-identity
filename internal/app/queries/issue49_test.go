package queries_test

import (
	"context"
	"errors"
	"testing"

	"github.com/techorionai/constellation-identity/internal/app/queries"
	"github.com/techorionai/constellation-identity/internal/domain"
	"github.com/techorionai/constellation-identity/internal/ports/clients"
)

// linkClients is a repository that has only PublicClientLinks.
type linkClients struct {
	clients.Repository // The test uses only the methods that the struct defines.
	links              []domain.ClientLink
	err                error
}

func (f *linkClients) PublicClientLinks(context.Context) ([]domain.ClientLink, error) {
	return f.links, f.err
}

// U5: the links are sorted by name. A client with no URL is not in the list.
func TestIssue49_U5_AppLinksSorted(t *testing.T) {
	repo := &linkClients{links: []domain.ClientLink{
		{Name: "zeta", PostLogoutRedirectURIs: []string{"https://z.example.com/"}},
		{Name: "no url"},
		{Name: "Alpha", PostLogoutRedirectURIs: []string{"https://a.example.com/"}},
		{Name: "mid", LoginRedirectURIs: []string{"https://m.example.com/cb"}},
	}}
	got, err := queries.NewAppLinks(repo).Execute(context.Background(), queries.AppLinks{})
	if err != nil {
		t.Fatal(err)
	}
	want := []queries.AppLink{
		{Name: "Alpha", URL: "https://a.example.com/"},
		{Name: "mid", URL: "https://m.example.com"},
		{Name: "zeta", URL: "https://z.example.com/"},
	}
	if len(got) != len(want) {
		t.Fatalf("links = %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("links[%d] = %v, want %v", i, got[i], want[i])
		}
	}
}

// U6: an error of the repository is an error of the query.
func TestIssue49_U6_AppLinksError(t *testing.T) {
	boom := errors.New("boom")
	_, err := queries.NewAppLinks(&linkClients{err: boom}).Execute(context.Background(), queries.AppLinks{})
	if !errors.Is(err, boom) {
		t.Fatalf("err = %v", err)
	}
}
