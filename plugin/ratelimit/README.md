# ratelimit

## Name

*ratelimit* - a globally partitioned, low-latency query quota for a cluster of
DNS nodes.

## Description

The *ratelimit* plugin limits queries per key in fixed windows. It is designed
for the case where independent CoreDNS nodes are behind a load balancer and an
attacker moves the same traffic between nodes. A purely local limiter gives
every node a full quota, so traffic rotated across N nodes can admit N times the
intended total. A synchronous shared counter fixes that but adds a network
round trip to every DNS decision.

This plugin uses deterministic quota partitioning instead:

* All nodes are configured with the same `window`, global `LIMIT` and
  `cluster-size`.
* Each node has a unique `node-index`. The global limit is divided into
  `cluster-size` slices, and the remainder is assigned to the lowest indexes.
  The slices sum to exactly `LIMIT`.
* A node spends only its own slice. The request path performs no network I/O,
  RPC, or distributed lock; it is one atomic compare-and-swap against the
  current window's counter.

The safety property is therefore local and does not depend on gossip or
replication convergence. If a node is lost, its slice is unused and total
capacity falls by that slice; the surviving nodes do not borrow it and cannot
fail open. This is the degraded mode. It deliberately prefers a smaller global
capacity over exceeding the configured global quota.

The key is selected with `key`:

* `client-ip` (default) - the transport peer address. When a trusted proxy
  protocol plugin is in use, `request.Request.IP()` returns the peer established
  by that layer.
* `qname` - the lower-cased question name.
* `global` - one shared key, for a cluster-wide query ceiling.

The key table is bounded by `max-keys`. When full, a new key is rejected rather
than evicting an existing counter, because evicting a live counter could reset
its usage and over-admit. Operators can raise `max-keys` to cover the expected
cardinality of client addresses or names.

### Failure and time assumptions

Every node should use an NTP-synchronized wall clock and the same window
duration. This aligns fixed-window boundaries across the cluster. The limiter
also keeps a monotonic epoch high-water mark, so a local wall-clock rollback
cannot reopen an old window and reset its counters.

`safe-start` defaults to `on`. It closes the window in which the process
starts. This prevents a restarted node from spending the same window's quota a
second time after losing its in-memory counters. The cost is at most one window
of fail-closed behavior after startup. Keep it enabled unless the process
lifecycle has an external guarantee that no previous instance could have used
the current window.

There must be exactly one active process per `node-index`. A rolling update that
runs the old and new process with the same index concurrently is outside the
safety model. Give the replacement a different index or stop the old process
first. Changing `cluster-size` requires reconfiguring all nodes as one
coordinated generation; stale sizes can make the slices overlap.

All key windows are fixed, not sliding. The global bound is exact within each
aligned window, including the default one-second window. Traffic may burst at a
window boundary up to the next window's quota, which is normal fixed-window
semantics.

## Syntax

~~~ txt
ratelimit LIMIT {
    window DURATION
    cluster-size N
    node-index I
    key client-ip|qname|global
    max-keys N
    safe-start on|off
}
~~~

* `LIMIT` is the global number of admitted queries per key per window across
  the whole cluster. It must be a positive integer.
* `window DURATION` is the quota window (default `1s`).
* `cluster-size N` is the number of nodes sharing `LIMIT` (default `1`). All
  nodes must use the same value.
* `node-index I` is this node's zero-based index, with `0 <= I < N` (default
  `0`). It must be unique in the cluster.
* `key` selects the quota key (default `client-ip`).
* `max-keys N` bounds the number of live keys in this process (default
  `65536`). Once full, unseen keys are denied.
* `safe-start on|off` closes the process start window (default `on`).

`period` is accepted as an alias for `window`; `cluster` and `nodes` are aliases
for `cluster-size`; and `node` is an alias for `node-index`.

## Examples

Run node 0 of a three-node cluster with a global limit of 12000 queries per
client address per second:

~~~ corefile
. {
    ratelimit 12000 {
        window 1s
        cluster-size 3
        node-index 0
        key client-ip
    }
    whoami
}
~~~

The other two nodes use the same `LIMIT`, `window` and `cluster-size` with
`node-index 1` and `node-index 2`. Each gets a slice of 4000. During a window,
the maximum admitted across all three nodes for one client is 12000, even when
the client alternates nodes on every query. If one node disappears, the
remaining maximum is 8000 rather than 12000, which is the intended degraded
capacity.

For a single cluster-wide ceiling rather than a per-client limit, use
`key global`. This is useful for protecting a shared upstream.

## Performance

The hot path is a sharded map lookup followed by an atomic compare-and-swap.
There is no lock on quota accounting and no I/O. The package includes:

* `TestDecisionP99UnderOneMillisecond`, which measures a 100,000-decision sample
  and fails if P99 exceeds 1 ms.
* `TestConcurrentAccountingIsExact`, which checks that exactly the configured
  number of concurrent decisions are admitted.
* `TestWeekLongSimulationNeverOvershoots`, which simulates 10,080 consecutive
  one-minute windows and verifies no per-window overshoot or long-run drift.

Run them with the race detector:

~~~ sh
go test -race ./plugin/ratelimit
~~~

## See Also

* The *acl* plugin for static access control.
* The *shed* plugin for overload protection at the UDP write boundary.
