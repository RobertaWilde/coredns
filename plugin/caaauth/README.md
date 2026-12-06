# caaauth

## Name

*caaauth* - mandatory CAA authorization enforcement for certificate issuance
requests, with violation alerting.

## Description

[CAA records](https://www.rfc-editor.org/rfc/rfc8659) (DNS Certification
Authority Authorization) tell the world which CAs may issue certificates for a
domain. Serving those records does not by itself stop an issuance pipeline
from asking an unauthorized CA: the authorization has to be checked at the
decision point, before the answer is returned.

The *caaauth* plugin is that enforcement point inside CoreDNS. It keeps the
required structural table

```text
domain  ->  allowed CA set
```

built from Corefile `authorize`/`wildcard` entries and/or real CAA resource
records loaded from a zone file (`issue` and `issuewild` tags, including the
empty `issue ";"` deny marker). Every actual issuance request -
`{domain, ca, issuer, wildcard}` - is evaluated against the table **before a
DNS verdict is written**:

- The CAA tree walk is implemented: a row at the requested name wins;
  otherwise the nearest ancestor row governs (CAA inheritance).
- Wildcard requests use the `issuewild` set when present and fall back to the
  ordinary `issue` set (RFC 8659). A row at the literal `*.example.com` owner
  only matches that wildcard name, never concrete siblings.
- Multiple CAs on one domain form a union allow set; the requested CA or
  issuer identity must be an exact or label-boundary-subdomain member.
- Contradictory statements (an explicit allow set together with an empty
  `issue ";"` marker) are flagged as a conflict and fail closed.
- A missing record is denied by default (fail-closed mandatory enforcement);
  `default-action allow` selects the RFC opt-in semantics where absence of CAA
  means no restriction.

Every check produces a `CheckRecord` that ties together the three required
elements - the requested domain, the table's allowed CA set and the actual
request - plus the decision. Denied checks drive the violation alert path: a
WARNING log line, the `coredns_caaauth_violations_total{reason}` counter and
an optional JSONL alert sink. All records can additionally be written to a
JSONL audit trail and kept in a bounded in-memory ring.

Issuance pipelines call the gate over DNS using a private EDNS(0) `LOCAL`
option (default code `65001`) carrying a JSON request. The plugin answers
with a TXT verdict (`verdict=allow|deny reason=...`) and returns `NOERROR` for
allow and `REFUSED` for deny. Non-check queries are passed through the chain
unchanged, so the plugin composes with `file`, `template`, `cache`, `log` and
the rest of CoreDNS. The same engine is exported as a Go API (`Guard.Check`)
for direct use by CA/ACME issuance services.

Example check request payload:

```json
{"domain":"www.example.com","ca":"letsencrypt.org","issuer":"R3"}
```

Example audit record:

```json
{
  "seq": 1,
  "timestamp": "2026-12-06T01:02:03Z",
  "domain": "www.example.com",
  "allowed_cas": ["letsencrypt.org", "pki.goog"],
  "request": {"domain": "www.example.com", "ca": "letsencrypt.org", "issuer": "R3"},
  "decision": {"allowed": true, "reason": "allow", "match": "ancestor",
               "governing_domain": "example.com", "matched_ca": "letsencrypt.org",
               "effective_cas": ["letsencrypt.org", "pki.goog"]}
}
```

## Syntax

~~~ txt
caaauth [DOMAIN CA...] {
    authorize DOMAIN CA...
    wildcard DOMAIN CA...
    caa-zone PATH [ORIGIN]
    default-action allow|deny
    audit stdout|PATH
    alert stdout|PATH
    buffer N
    alert-buffer N
    check-code CODE
}
~~~

- `DOMAIN CA...` on the directive line is a shorthand for one `authorize`
  entry: the first argument is the domain, the rest are allowed CA identities.
- `authorize DOMAIN CA...` adds CAs to the ordinary (`issue`) allowed set of
  `DOMAIN`. `DOMAIN` may itself be a wildcard owner such as `*.example.com`.
- `wildcard DOMAIN CA...` adds CAs to the `issuewild` set used for wildcard
  certificate requests under `DOMAIN`.
- `caa-zone PATH [ORIGIN]` parses a zone file and loads all CAA records into
  the table. `ORIGIN` defaults to `.`; pass e.g. `example.com.` for relative
  owner names.
- `default-action` decides the verdict when no row exists on the CAA walk
  (record absent). Defaults to `deny`; set `allow` for RFC CAA opt-in
  semantics.
- `audit stdout|PATH` emits one JSON `CheckRecord` per check (logger or JSONL
  file). A bounded in-memory ring is always retained (`buffer N`, default
  `1024`; `0` disables retention).
- `alert stdout|PATH` emits one JSON `ViolationEvent` per denied check in
  addition to the always-on WARNING log and Prometheus counters. The violation
  ring capacity is set with `alert-buffer N` (default `1024`).
- `check-code CODE` sets the EDNS(0) LOCAL option code used for check queries
  (default `65001`, in the RFC 6891 private-use range).

Metrics exposed under the `coredns_caaauth_*` namespace:

- `coredns_caaauth_checks_total{result="allow|deny"}` - checks evaluated.
- `coredns_caaauth_violations_total{reason}` - denied issuance paths.
- `coredns_caaauth_table_domains` - domain rows in the table after load.

The validation hot path is allocation-conscious. The package gate
`TestPerformanceBudget100k` evaluates 100,000 full checks (record construction
plus metrics and discard sinks) with a table of thousands of domains and
enforces a best-of-3 budget of 500 ms.

## Examples

Enforce an inline allow list with fail-closed missing records and log every
check/violation through the CoreDNS logger:

~~~ corefile
. {
    caaauth {
        authorize example.com letsencrypt.org pki.goog
        wildcard example.com letsencrypt.org
        default-action deny
        audit stdout
        alert stdout
    }
    log
}
~~~

Load the allowed CA sets from the domain's real CAA zone file, keep JSONL
audit and violation trails on disk and use RFC opt-in semantics for domains
without any CAA record (this production-style snippet references files that
must exist on the host):

~~~ conf
. {
    caaauth {
        caa-zone /etc/coredns/caa.example.com.zone example.com.
        authorize example.org letsencrypt.org
        default-action allow
        audit /var/log/coredns/caa-audit.jsonl
        alert /var/log/coredns/caa-violations.jsonl
        buffer 4096
        alert-buffer 4096
    }
    prometheus :9153
    log
}
~~~

Send a check query with `dig`-style EDNS metadata through the Go client API
(the wire payload is a JSON EDNS0 LOCAL option):

```go
req := new(dns.Msg)
req.SetQuestion("caa-check.example.", dns.TypeTXT)
req.SetEdns0(4096, false)
payload, _ := json.Marshal(caaauth.Request{
    Domain: "www.example.com",
    CA:     "letsencrypt.org",
})
req.IsEdns0().Option = append(req.IsEdns0().Option,
    &dns.EDNS0_LOCAL{Code: 65001, Data: payload})
resp, _, err := new(dns.Client{}).Exchange(req, "127.0.0.1:53")
```

The same decision is available in-process for issuance services:

```go
guard := caaauth.NewGuard(caaauth.Config{Table: table, DefaultAction: caaauth.DefaultActionDeny})
record := guard.Check(caaauth.Request{Domain: "example.com", CA: "letsencrypt.org"})
if !record.Decision.Allowed {
    // block issuance; the violation alert has already been dispatched
}
```

## Boundary behavior

- **Record missing**: no row on the name-to-root walk -> `record-missing`;
  denied under `default-action deny` (default), allowed under `allow`.
- **Record empty**: a CAA `issue ";"` marker (or a row with no authorizing
  tag) yields `empty-authorization` / `no-authorizing-caa-tag` and denies all
  CAs.
- **Wildcard record**: `issuewild` and `*.owner` rows follow RFC 8659
  precedence and never authorize concrete sibling names.
- **Multiple CA conflict**: several `issue` CAs merge into one union set; an
  empty deny marker coexisting with explicit allows is reported as
  `conflicting-authorization` and fails closed.

## See Also

[RFC 8659 - DNS Certification Authority Authorization (CAA) Resource Record](https://www.rfc-editor.org/rfc/rfc8659),
[CoreDNS plugin documentation](https://coredns.io/plugins/),
[*acl* plugin](https://coredns.io/plugins/acl/).
