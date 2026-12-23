package handlers

import "net/http"

// Discovery returns the OAuth 2.0 Authorization Server Metadata.
// cimdEnabled advertises Client ID Metadata Document support; when
// false the key is absent, not false.
func Discovery(baseURL string, cimdEnabled bool) http.HandlerFunc {
	meta := map[string]any{
		"issuer":                           baseURL,
		"authorization_endpoint":           baseURL + "/authorize",
		"token_endpoint":                   baseURL + "/token",
		"registration_endpoint":            baseURL + "/register",
		"response_types_supported":         []string{"code"},
		"grant_types_supported":            []string{"authorization_code", "refresh_token"},
		"code_challenge_methods_supported": []string{"S256"},
		// RFC 8414 §2 (OPTIONAL). The /callback redirect always
		// emits parameters in the query component (authzResponseURL).
		// Some clients default to fragment mode without this hint and
		// then fail to parse the redirect; advertising "query"
		// removes the ambiguity.
		"response_modes_supported": []string{"query"},
		// PKCE-only proxy: no client secrets are validated
		"token_endpoint_auth_methods_supported": []string{"none"},
		// scopes_supported is omitted: the proxy carries no scope model,
		// and RFC 8414 §3.2 forbids claims with zero elements.
		// RFC 9207 §3 / RFC 9700 §2.1.4 (mix-up defense). The /callback
		// redirect emits the `iss` parameter on every authorization
		// response (success AND error). Strict clients gate the check
		// on this metadata flag — if it's missing, they ignore `iss`
		// and the defense is silently disabled. We always emit it.
		"authorization_response_iss_parameter_supported": true,
	}
	if cimdEnabled {
		// MCP Authorization 2026-07-28 / draft-ietf-oauth-client-id-metadata-document-02 §5.
		meta["client_id_metadata_document_supported"] = true
	}

	return func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, meta)
	}
}
