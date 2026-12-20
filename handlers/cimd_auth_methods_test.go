package handlers

import (
	"testing"

	"github.com/babs/mcp-auth-proxy/config"
)

func TestCIMDPublicMethodNegotiation(t *testing.T) {
	const id = "https://client.example/oauth/client.json"
	const base = `{"client_id":"` + id + `","redirect_uris":["https://app.example/cb"]`
	const jwt = `,"token_endpoint_auth_method":"private_key_jwt"`
	const public = `,"token_endpoint_auth_method":"none"`
	const methods = `,"token_endpoint_auth_methods_supported":`
	const both = methods + `["none","private_key_jwt"]`
	for _, tc := range []struct {
		name   string
		fields string
		accept bool
	}{
		{"legacy omitted", "", true},
		{"legacy public", public, true},
		{"legacy signed only", jwt, false},
		{"dual with signed preference", jwt + both, true},
		{"dual without preference", both, true},
		{"other public key alternative", methods + `["tls_client_auth","none"]`, true},
		{"dual with public preference", public + both, true},
		{"preference absent from list", jwt + methods + `["none"]`, false},
		{"null preference", `,"token_endpoint_auth_method":null` + both, false},
		{"empty preference", `,"token_endpoint_auth_method":""`, false},
		{"dual reversed", jwt + methods + `["private_key_jwt","none"]`, true},
		{"public list only", methods + `["none"]`, true},
		{"signed list only", methods + `["private_key_jwt"]`, false},
		{"no overlap despite preference", public + methods + `["private_key_jwt"]`, false},
		{"unsupported legacy secret", `,"token_endpoint_auth_method":"client_secret_basic"` + both, false},
		{"secret basic", methods + `["none","client_secret_basic"]`, false},
		{"secret post", methods + `["client_secret_post","none"]`, false},
		{"secret jwt", methods + `["none","client_secret_jwt"]`, false},
		{"null list", public + methods + "null", false},
		{"empty list", public + methods + "[]", false},
		{"scalar", public + methods + `"none"`, false},
		{"wrong case", jwt + methods + `["NONE"]`, false},
		{"bad element", jwt + methods + `["none",1]`, false},
		{"null element", jwt + methods + `["none",null]`, false},
		{"empty element", jwt + methods + `["none",""]`, false},
		{"whitespace element", methods + `["none"," "]`, false},
		{"secret still forbidden", jwt + both + `,"client_secret":"synthetic"`, false},
		{"secret expiry still forbidden", jwt + both + `,"client_secret_expires_at":0`, false},
		{"wrong grant", jwt + both + `,"grant_types":["client_credentials"]`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, ce := parseCIMDDocument([]byte(base+tc.fields+"}"), id, config.RedirectAllowlist{}, config.WebRedirectAllowlist{})
			if (ce == nil) != tc.accept {
				t.Fatalf("accepted = %t, want %t", ce == nil, tc.accept)
			}
		})
	}
}
