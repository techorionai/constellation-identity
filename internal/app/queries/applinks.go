package queries

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/techorionai/constellation-platform-go/executor"

	"github.com/techorionai/constellation-identity/internal/ports/clients"
)

// AppLinks is the input of the app links query. It has no field.
type AppLinks struct{}

// AppLink is a link to the home page of an app.
type AppLink struct {
	Name string
	URL  string
}

// AppLinksQuery lists the links to the apps of the enabled public clients. A
// client with no usable home URL is not in the list.
type AppLinksQuery struct {
	repo clients.Repository
}

var _ executor.ExecutorWithReturn[AppLinks, []AppLink] = (*AppLinksQuery)(nil)

// NewAppLinks makes the query.
func NewAppLinks(repo clients.Repository) *AppLinksQuery {
	return &AppLinksQuery{repo: repo}
}

// Execute returns the links, sorted by name.
func (q *AppLinksQuery) Execute(ctx context.Context, _ AppLinks) ([]AppLink, error) {
	list, err := q.repo.PublicClientLinks(ctx)
	if err != nil {
		return nil, fmt.Errorf("list the public clients: %w", err)
	}
	out := make([]AppLink, 0, len(list))
	for _, c := range list {
		if u := c.HomeURL(); u != "" {
			out = append(out, AppLink{Name: c.Name, URL: u})
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := strings.ToLower(out[i].Name), strings.ToLower(out[j].Name)
		if a != b {
			return a < b
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}
