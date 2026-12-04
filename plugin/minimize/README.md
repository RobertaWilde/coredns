# minimize

## Name

*minimize* - response minimization with internal-domain leak detection and
auditable trimming.

## Description

The *minimize* plugin sits in the plugin chain like the built-in
[*minimal*](https://coredns.io/plugins/minimal/) plugin: it captures the
response produced by the plugins below it, removes records that are outside the
query's authoritative answer set, detects internal domain names leaked in the
response (most commonly unsolicited records in the ADDITIONAL section) and
writes an audit record describing the **query**, the **allowed record set**
and the **trimmed items**.

Unlike *minimal*, which drops the whole AUTHORITY and ADDITIONAL sections of
every positive response, *minimize* is policy- and dependency-aware:

- The QUESTION and the entire ANSWER section are preserved verbatim. The
  answer RRset, CNAME/DNAME chains (including chains that cross zones) and
  wildcard answers therefore keep exactly their original semantics.
- EDNS(0) `OPT`, `TSIG` and `SIG(0)` meta records in ADDITIONAL are always
  retained.
- AUTHORITY/ADDITIONAL records are retained only when their owner name is in
  the dependency closure of the answer chain (all answer owners and RDATA
  target names), or - for negative (`NXDOMAIN`/NODATA) and referral responses -
  in the AUTHORITY skeleton graph. This keeps required glue (for example `A`
  `/AAAA` records for delegation `NS` targets).
- Every other record is trimmed and recorded with a reason and, when its owner
  or RDATA name matches a configured internal-domain suffix, a leak flag.
- Internal-domain names are scanned across the whole message. Leaking records
  that are trimmed are reported with `action: "trimmed"`; internal names that
  must survive because they are part of the preserved answer chain or required
  glue are reported with `action: "retained"` so misconfiguration stays visible.

Every processed query produces one `AuditRecord` (also exposed through the
in-memory ring and optional JSONL sink):

```json
{
  "seq": 1,
  "timestamp": "2026-12-05T01:02:03Z",
  "query": {"name": "app.example.com.", "type": 1, "class": 1},
  "client_ip": "10.0.0.5",
  "rcode": 0,
  "changed": true,
  "allowed": [
    {"section": "answer", "name": "app.example.com.", "type": 1, "ttl": 30},
    {"section": "additional", "name": ".", "type": 41, "ttl": 0}
  ],
  "trimmed": [
    {
      "section": "additional", "name": "db.internal.corp.", "type": 1, "ttl": 60,
      "data": "db.internal.corp. 60 IN A 10.1.2.3",
      "reason": "outside-allowed-set", "leak": true, "match": "internal.corp"
    }
  ],
  "leaks": [
    {"name": "db.internal.corp.", "section": "additional", "type": 1,
     "match": "internal.corp", "action": "trimmed"}
  ]
}
```

The plugin is safe to combine with the existing chain. Register it next to
*minimal* in `plugin.cfg` (the shipped build already includes it); in a
Corefile it is placed by the fixed directive order so that outer plugins such
as *cache* and *log* observe the minimized response.

## Syntax

~~~ txt
minimize [SUFFIX...] {
    internal SUFFIX...
    audit stdout|PATH
    buffer N
    compact-audit
    disable-default-internal
}
~~~

- `SUFFIX...` (directive arguments) are extra internal-domain suffixes. They
  are matched label-aware: `.internal.corp` matches `db.internal.corp` but not
  `notinternal.corp`.
- `internal SUFFIX...` adds internal-domain suffixes inside the block. The
  built-in defaults `.internal`, `.intranet`, `.corp`, `.lan`, `.local` and
  `.home.arpa` are always included unless `disable-default-internal` is set.
  When several suffixes match, the most specific (longest) one is reported.
- `audit stdout` emits one JSON audit record per query through the CoreDNS
  logger. `audit PATH` appends JSONL records to `PATH` (created if missing).
  Without `audit`, records are still kept in the bounded in-memory ring and
  returned by the engine API.
- `buffer N` sets the in-memory audit ring capacity (default `1024`; `0`
  disables retention). The ring is primarily for diagnostics and in-process
  inspection.
- `compact-audit` omits the full RR text from trimmed audit items to reduce
  allocation cost at very high query rates; the query/allowed/trimmed structure
  and all identity fields are always produced.
- `disable-default-internal` disables the built-in suffix list so only
  configured suffixes drive leak detection.

Metrics are exposed under the `coredns_minimize_*` namespace:

- `coredns_minimize_requests_total` - responses processed.
- `coredns_minimize_trimmed_records_total{section}` - records removed.
- `coredns_minimize_leaks_detected_total{action}` - internal names found
  (`trimmed` or `retained`).

The minimization core is a pure, allocation-conscious function. A benchmark
gate in the package (`TestPerformanceBudget100k`) processes 100,000
representative responses in well under 500 ms on the reference environment.

## Examples

Minimize responses from an authoritative *file* zone and audit trimmed leaks to
a JSONL file:

~~~ corefile
example.com {
    file /etc/coredns/example.com.zone example.com
    minimize internal.corp .internal {
        audit /var/log/coredns/minimize-audit.jsonl
        buffer 4096
    }
    log
}
~~~

Sanitize responses from a *template* backend that stuffs extra records, and let
*cache* cache only the minimized answer:

~~~ corefile
. {
    cache 30
    template IN A app.example.com {
        match ^app[.]example[.]com[.]$
        answer "{{ .Name }} 30 IN A 203.0.113.10"
        additional "db.internal.corp. 60 IN A 10.1.2.3"
        additional "cache.internal.corp. 60 IN A 10.1.2.4"
    }
    minimize {
        internal internal.corp
        audit stdout
    }
}
~~~

## Semantics and boundaries

The trimming rule is designed so minimization never changes answer semantics:

- Additional records carrying internal domains that are not referenced by the
  answer/authority closure are removed (the reported leak scenario).
- A CNAME chain crossing zones is entirely contained in ANSWER and is preserved
  link by link; closure records in ADDITIONAL (for example an address for a
  chain target) are kept.
- Wildcard answers, whether returned with the literal `*.zone` owner or
  synthesized under the queried name, are preserved because ANSWER is never
  filtered.
- A response with an empty ANSWER (NODATA/NXDOMAIN) keeps its SOA/NS authority
  skeleton and rcode; the plugin never fabricates an answer.

## See Also

[*minimal* plugin](https://coredns.io/plugins/minimal/),
[RFC 1034](https://www.rfc-editor.org/rfc/rfc1034) (DNS concepts),
[RFC 9156](https://www.rfc-editor.org/rfc/rfc9156) (query name minimization).
