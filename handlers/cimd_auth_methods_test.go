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
		want   cimdResult
	}{
		{"legacy omitted", "", cimdOK},
		{"legacy public", public, cimdOK},
		{"legacy signed only", jwt, cimdAuthMethodUnsupported},
		{"legacy other non-secret", `,"token_endpoint_auth_method":"tls_client_auth"`, cimdDocInvalid},
		{"dual with signed preference", jwt + both, cimdOK},
		{"dual without preference", both, cimdOK},
		{"other public key alternative", methods + `["tls_client_auth","none"]`, cimdOK},
		{"other public key preference in list", `,"token_endpoint_auth_method":"tls_client_auth"` + methods + `["none","tls_client_auth"]`, cimdOK},
		{"other public key preference without none", `,"token_endpoint_auth_method":"tls_client_auth"` + methods + `["tls_client_auth"]`, cimdAuthMethodUnsupported},
		{"other public key list without none", methods + `["tls_client_auth"]`, cimdAuthMethodUnsupported},
		{"other public key preference absent from list", `,"token_endpoint_auth_method":"tls_client_auth"` + both, cimdDocInvalid},
		{"dual with public preference", public + both, cimdOK},
		{"preference absent from list", jwt + methods + `["none"]`, cimdDocInvalid},
		{"null preference", `,"token_endpoint_auth_method":null` + both, cimdOK},
		{"null preference alone", `,"token_endpoint_auth_method":null`, cimdOK},
		{"empty preference", `,"token_endpoint_auth_method":""`, cimdDocInvalid},
		{"dual reversed", jwt + methods + `["private_key_jwt","none"]`, cimdOK},
		{"public list only", methods + `["none"]`, cimdOK},
		{"signed list only", methods + `["private_key_jwt"]`, cimdAuthMethodUnsupported},
		{"signed preference and signed list", jwt + methods + `["private_key_jwt"]`, cimdAuthMethodUnsupported},
		{"no overlap despite preference", public + methods + `["private_key_jwt"]`, cimdDocInvalid},
		{"unsupported legacy secret", `,"token_endpoint_auth_method":"client_secret_basic"` + both, cimdDocInvalid},
		{"secret basic", methods + `["none","client_secret_basic"]`, cimdDocInvalid},
		{"secret post", methods + `["client_secret_post","none"]`, cimdDocInvalid},
		{"secret jwt", methods + `["none","client_secret_jwt"]`, cimdDocInvalid},
		{"null list", public + methods + "null", cimdOK},
		{"null list with signed preference", jwt + methods + "null", cimdAuthMethodUnsupported},
		{"null list alone", methods + "null", cimdOK},
		{"empty list", public + methods + "[]", cimdDocInvalid},
		{"empty list alone", methods + "[]", cimdDocInvalid},
		{"scalar", public + methods + `"none"`, cimdDocInvalid},
		{"wrong case", jwt + methods + `["NONE"]`, cimdDocInvalid},
		{"wrong case alone", methods + `["NONE"]`, cimdAuthMethodUnsupported},
		{"bad element", jwt + methods + `["none",1]`, cimdDocInvalid},
		{"null element", jwt + methods + `["none",null]`, cimdDocInvalid},
		{"empty element", jwt + methods + `["none",""]`, cimdDocInvalid},
		{"whitespace element", methods + `["none"," "]`, cimdDocInvalid},
		{"secret still forbidden", jwt + both + `,"client_secret":"synthetic"`, cimdDocInvalid},
		{"secret expiry still forbidden", jwt + both + `,"client_secret_expires_at":0`, cimdDocInvalid},
		{"wrong grant", jwt + both + `,"grant_types":["client_credentials"]`, cimdDocInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, ce := parseCIMDDocument([]byte(base+tc.fields+"}"), id, config.RedirectAllowlist{}, config.WebRedirectAllowlist{})
			if tc.want == cimdOK {
				if ce != nil {
					t.Fatalf("got error %#v, want accepted", ce)
				}
				return
			}
			if ce == nil {
				t.Fatalf("accepted, want %s", tc.want)
			}
			if ce.Result != tc.want {
				t.Fatalf("result = %q, want %q (%v)", ce.Result, tc.want, ce)
			}
		})
	}
}
