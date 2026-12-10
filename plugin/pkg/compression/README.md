# compression

Package `compression` validates DNS name compression pointers in untrusted wire
messages before a parser follows them.

## Verdicts

`CheckName` validates one encoded name at a caller-supplied offset and returns
a stable `Result`:

| `Kind` | Meaning | Default action |
| --- | --- | --- |
| `valid` | Literal labels and legal backward compression chain are within the packet and caps | Accept |
| `forward_pointer` | A pointer targets the same or a later offset; RFC 1035 requires a prior occurrence | Reject |
| `cycle_pointer` | Pointer traversal returns to an already visited offset | Reject |
| `out_of_bounds` | A name byte or decoded pointer target is outside the message slice | Reject |
| `malformed` | Truncated name/pointer, reserved label bits, excessive name length, or pointer-chain cap | Reject |

Set `Options.AllowForwardPointers` to `true` only for compatibility with
parsers that intentionally tolerate non-RFC pointer directions. Cycle, bounds,
length, and chain caps remain enforced.

`CheckMessage` walks a complete DNS message structure: the header, questions,
RR owner names, and domain-name fields in the common RDATA types. Unknown RDATA
is skipped using its bounded `RDLENGTH` framing.

## Service usage

```go
guard := compression.New(compression.Options{
    Metrics: compression.NewMetrics(),
})

result := guard.CheckName(wire, nameOffset)
if !result.Valid() {
    // result.Kind and result.Reason are stable labels for logging/metrics.
    return result, result
}
```

For a complete response received from an upstream transport:

```go
report := compression.Default().CheckMessage(wire)
if !report.Valid() {
    return nil, report.Result
}
```

A `Guard` is immutable after construction apart from its lock-free `Metrics`.
One guard can be shared by all query goroutines. The per-name traversal uses a
fixed-size visited array and a hard pointer-chain cap; it does not allocate a
map or grow a slice for attacker-controlled chains.

Rejections are exported as
`coredns_dns_compression_rejections_total{kind,reason}`. A guard with an
isolated `Metrics` value also exposes atomic counters through `Metrics.Snapshot`.

## Integration

- `plugin/pkg/proxy/connect.go` validates ordinary UDP, TCP, and DNS-over-TLS
  upstream responses and hard-rejects pointer-graph violations while retaining
  the existing truncation and mismatched-UDP-datagram recovery paths.
- `plugin/pkg/proxy/doq.go` validates DNS-over-QUIC response wires before
  `dns.Msg.Unpack`.
- `plugin/pkg/doh/doh.go` validates DNS-over-HTTPS response wires.
- `plugin/pkg/dnsutil/message.go` validates DoH/DoH3 request wires before
  unpacking.

## Verification

```sh
go test -race ./plugin/pkg/compression ./plugin/pkg/proxy ./plugin/pkg/doh ./plugin/pkg/dnsutil
go test ./plugin/forward ./core/dnsserver
go test ./plugin/pkg/compression -fuzz=FuzzCheckName -fuzztime=15s
go test ./plugin/pkg/compression -fuzz=FuzzCheckMessage -fuzztime=20s
go test ./plugin/pkg/compression -run '^$' -bench='Benchmark(GuardCheckNameLegal|DNSUnpackDomainNameLegal|GuardCheckMessageCompressedResponse|DNSMsgUnpackCompressedResponse)$' -benchmem -count=7
```

On the verification machine, the median `CheckName` cost was about 0.83x of
`dns.UnpackDomainName`, and median `CheckMessage` cost was about 0.54x of
`dns.Msg.Unpack` for a compressed CNAME response. Both validator benchmarks
reported zero allocations per operation.
