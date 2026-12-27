---
title: Runbooks
linkTitle: Runbooks
weight: 60
---

Operational procedures for running `mcp-auth-proxy` in production. All runbooks assume the steady-state Redis setup described in [Redis in production](/docs/redis-production/).

{{< cards >}}
  {{< card link="key-rotation" title="Key rotation" icon="key" subtitle="Scheduled annual rotation or emergency rollover of TOKEN_SIGNING_SECRET." >}}
  {{< card link="revoke" title="Bulk token revocation" icon="lock-closed" subtitle="Force every outstanding session through /authorize again via REVOKE_BEFORE." >}}
  {{< card link="redis-outage" title="Redis outage" icon="exclamation" subtitle="Mitigate Redis downtime, including the REDIS_REQUIRED=false escape hatch." >}}
  {{< card link="idp-outage" title="IdP outage" icon="server" subtitle="Handle OIDC IdP unavailability while existing sessions refresh (except in forwarding mode)." >}}
  {{< card link="consent-denials" title="Consent denial spike" icon="shield-check" subtitle="Triage spikes on mcp_auth_consent_decisions_total{decision=\"denied\"}." >}}
  {{< card link="client-registration-expired" title="Client registration expired" icon="clipboard-list" subtitle="Diagnose invalid_client errors caused by expired DCR registrations." >}}
{{< /cards >}}
