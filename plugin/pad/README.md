# pad
## Name
*pad* - pads DNS responses to fixed length buckets using EDNS(0) PADDING.

## Description
Encrypted DNS transports such as DNS over TLS, HTTPS, HTTP/3 or QUIC hide the
query name and answer content, but the length of a response still leaks
information: an observer can correlate response sizes with known site profiles
and guess which name was queried.

The *pad* plugin maps every response to the next fixed size bucket and adds an
EDNS(0) PADDING option ([RFC 7830](https://www.rfc-editor.org/rfc/rfc7830)) so
that responses of similar content become indistinguishable on the wire.

The bucket strategy is an explicit response length to bucket to padding bytes
mapping. Buckets are sorted, strictly increasing and therefore monotonic and
non-overlapping: bucket *i* covers the length range
`(boundary[i-1], boundary[i]]`. A response whose length equals a boundary lands
on that boundary with zero payload padding. A response longer than the largest
usable bucket, or larger than the requester's EDNS(0) UDP buffer, is sent
unpadded and accounted for instead of being truncated.

The plugin verifies the wire length after adding the PADDING option. If the
actual length does not equal the selected bucket, the padding is removed and the
response is passed through unchanged with a `verify_failed` metric.

## Syntax
```txt
pad [BOUNDARY...]
```

**[BOUNDARY...]** optionally lists the bucket boundaries in bytes, in strictly
increasing order. Each boundary must be between 16 and 65535. When no boundary
is given the plugin uses the defaults:

```txt
128 256 384 512 640 768 896 1024 1152 1232 1536 2048 4096
```

The first ten boundaries grow in 128 byte blocks up to 1232 bytes, the
recommended EDNS(0) UDP payload size that avoids IP fragmentation; the larger
boundaries cover TCP and encrypted HTTP transports.

## Metrics
If monitoring is enabled (via the *prometheus* plugin) the following metrics
are exported:

- `coredns_pad_requests_total{server}` - responses processed by the plugin.
- `coredns_pad_padding_bytes_total{server}` - total PADDING payload bytes added.
- `coredns_pad_bucket_total{server,bucket}` - responses padded into each bucket.
- `coredns_pad_skipped_total{server,reason}` - unpadded responses, with reason
  `no_bucket`, `empty` or `verify_failed`.

## Examples
Pad every response using the default buckets:

```corefile
. {
    pad
    forward . 1.1.1.1
}
```

Use custom 256 byte blocks up to the fragmentation-safe UDP size:

```corefile
. {
    pad 256 512 768 1024 1232
    forward . 1.1.1.1
}
```

## Considerations
- UDP responses are never padded beyond the requester's advertised EDNS(0)
  buffer size; responses that would exceed it are sent unpadded.
- A response with no resource records (or a nil message) is treated as empty
  and is not padded.
- Padding only protects length metadata; the query must still travel over an
  encrypted transport to hide its content.
