# Logged deviations

Known review findings left as they are, with the condition that reopens
them. Those about `REDIRECT_URIS_ALLOWLIST` globs and redirect-URI logs
are in `specs.md`, "Logged deviations".

| Finding | Why it stays | Reopen when |
|---|---|---|
| Two first approvals (`POST /consent`, or `/authorize` with `RENDER_CONSENT_PAGE=false`) sent at the same time by a browser without a flow cookie get two nonces. The second cookie replaces the first, so one of the two sign-ins ends in 403 `callback_cookie_invalid` | The window is one round trip and starting again works | Users report it |
| Missing `response_type` on `/authorize` or missing `grant_type` on `/token` answers `unsupported_response_type` / `unsupported_grant_type` instead of `invalid_request` (RFC 6749 §§4.1.2.1, 5.2) | Pre-existing behavior; no client depends on distinguishing missing vs unknown there | A conformance suite or client breaks on it |
| The `client.Typ` check in `openAndValidateClient` has no direct unit test hitting that branch | The AES-GCM AAD purpose check rejects wrong-purpose blobs upstream before JSON unmarshaling, so the branch is defense-in-depth | The purpose-binding layer changes |
| A redirect host that a browser resolves to loopback without being written as one (`https://127.1/cb`, fullwidth digits, `localhost` with a soft hyphen in it) gets no "runs on this computer" notice, and a short numeric host is not expanded (`127.1`, not `127.0.0.1`) | Only `https` is registrable in these forms, so the local listener needs a certificate the browser trusts, and none of them can imitate a domain name | A client uses such a host |
| On `POST /register`, valid JSON followed by more than 1 MiB of whitespace triggers `*http.MaxBytesError` on the trailing-data `Decode`, answering `400 invalid_request` with `reason=trailing_json` instead of `413` / `body_too_large` | Pre-existing 400 status; `MaxBytesReader` still caps memory at 1 MiB | Operators need 413 for trailing-whitespace overflow |
