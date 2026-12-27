package acme

import (
	"context"
	"testing"

	"github.com/hashicorp/vault/sdk/framework"
	"github.com/hashicorp/vault/sdk/logical"
	"github.com/stretchr/testify/require"
)

// Vault asks every mounted backend for its OpenAPI document when serving
// sys/internal/specs/openapi, so a failure here breaks the whole API Explorer.
func TestOpenAPIDocument(t *testing.T) {
	config := logical.TestBackendConfig()
	config.StorageView = &logical.InmemStorage{}
	config.System = &logical.StaticSystemView{PluginEnvironment: &logical.PluginEnvironment{}}
	b, err := Factory("test")(context.Background(), config)
	require.NoError(t, err)

	resp, err := b.HandleRequest(context.Background(), &logical.Request{
		Operation: logical.HelpOperation,
		Storage:   config.StorageView,
	})
	require.NoError(t, err)

	doc, ok := resp.Data["openapi"].(*framework.OASDocument)
	require.True(t, ok, "expected an OpenAPI document in the help response")

	for _, path := range []string{
		"/accounts/{account}",
		"/roles/{role}",
		"/certs/{role}",
		"/cache",
	} {
		t.Run(path, func(t *testing.T) {
			require.Contains(t, doc.Paths, path)
		})
	}
}
