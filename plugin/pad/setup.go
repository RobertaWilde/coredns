package pad

import (
	"strconv"

	"github.com/coredns/caddy"
	"github.com/coredns/coredns/core/dnsserver"
	"github.com/coredns/coredns/plugin"
)

func init() { plugin.Register("pad", setup) }

func setup(c *caddy.Controller) error {
	strategy, err := parsePad(c)
	if err != nil {
		return plugin.Error("pad", err)
	}

	dnsserver.GetConfig(c).AddPlugin(func(next plugin.Handler) plugin.Handler {
		return Pad{Next: next, Strategy: strategy, Stats: &Stats{}}
	})

	return nil
}

// parsePad reads a single pad block:
//
//	pad [BOUNDARY...]
//
// With no boundaries the default buckets are used. Explicit boundaries are
// bucket sizes in bytes and must be strictly increasing.
func parsePad(c *caddy.Controller) (*Strategy, error) {
	var boundaries []int

	for c.Next() {
		args := c.RemainingArgs()
		for _, arg := range args {
			boundary, err := strconv.Atoi(arg)
			if err != nil {
				return nil, c.ArgErr()
			}
			boundaries = append(boundaries, boundary)
		}

		// The plugin takes no block directives, only positional boundaries.
		for c.NextBlock() {
			return nil, c.ArgErr()
		}
	}

	strategy, err := NewStrategy(boundaries)
	if err != nil {
		return nil, err
	}
	return strategy, nil
}
