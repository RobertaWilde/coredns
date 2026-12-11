package ratelimit

import (
	"strconv"
	"strings"
	"time"

	"github.com/coredns/caddy"
	"github.com/coredns/coredns/core/dnsserver"
	"github.com/coredns/coredns/plugin"
)

func init() { plugin.Register(pluginName, setup) }

func setup(c *caddy.Controller) error {
	rl, err := parse(c)
	if err != nil {
		return plugin.Error(pluginName, err)
	}

	dnsserver.GetConfig(c).AddPlugin(func(next plugin.Handler) plugin.Handler {
		rl.Next = next
		return rl
	})
	return nil
}

func parse(c *caddy.Controller) (*RateLimit, error) {
	var (
		rl      *RateLimit
		seen    bool
		keyMode = keyClientIP
		cfg     = LimiterConfig{
			Window:      time.Second,
			ClusterSize: 1,
			MaxKeys:     defaultMaxKeys,
			SafeStart:   true,
		}
	)

	for c.Next() {
		if seen {
			return nil, plugin.ErrOnce
		}
		seen = true

		args := c.RemainingArgs()
		if len(args) != 1 {
			return nil, c.ArgErr()
		}
		limit, err := strconv.ParseUint(args[0], 10, 64)
		if err != nil || limit == 0 {
			return nil, c.Errf("limit must be a positive integer, got %q", args[0])
		}
		cfg.Limit = limit

		for c.NextBlock() {
			option := c.Val()
			values := c.RemainingArgs()
			switch option {
			case "window", "period":
				if len(values) != 1 {
					return nil, c.ArgErr()
				}
				window, err := time.ParseDuration(values[0])
				if err != nil || window <= 0 {
					return nil, c.Errf("window must be a positive duration, got %q", values[0])
				}
				cfg.Window = window
			case "cluster-size", "cluster", "nodes":
				if len(values) != 1 {
					return nil, c.ArgErr()
				}
				size, err := strconv.ParseUint(values[0], 10, 32)
				if err != nil || size == 0 {
					return nil, c.Errf("cluster size must be a positive integer, got %q", values[0])
				}
				cfg.ClusterSize = uint32(size)
			case "node-index", "node":
				if len(values) != 1 {
					return nil, c.ArgErr()
				}
				index, err := strconv.ParseUint(values[0], 10, 32)
				if err != nil {
					return nil, c.Errf("node index must be a non-negative integer, got %q", values[0])
				}
				cfg.NodeIndex = uint32(index)
			case "key":
				if len(values) != 1 {
					return nil, c.ArgErr()
				}
				mode := strings.ToLower(values[0])
				switch mode {
				case keyClientIP, "client", "ip":
					keyMode = keyClientIP
				case keyQName, "name":
					keyMode = keyQName
				case keyGlobal, "all":
					keyMode = keyGlobal
				default:
					return nil, c.Errf("unknown key mode %q", values[0])
				}
			case "max-keys":
				if len(values) != 1 {
					return nil, c.ArgErr()
				}
				maxKeys, err := strconv.ParseInt(values[0], 10, 32)
				if err != nil || maxKeys <= 0 {
					return nil, c.Errf("max keys must be a positive integer, got %q", values[0])
				}
				cfg.MaxKeys = int(maxKeys)
			case "safe-start":
				if len(values) != 1 {
					return nil, c.ArgErr()
				}
				safe, ok := parseBool(values[0])
				if !ok {
					return nil, c.Errf("safe-start must be on or off, got %q", values[0])
				}
				cfg.SafeStart = safe
			default:
				return nil, c.Errf("unknown option %q", c.Val())
			}
		}
	}

	limiter, err := NewLimiter(cfg)
	if err != nil {
		return nil, c.Err(err.Error())
	}
	rl = &RateLimit{limiter: limiter, keyMode: keyMode}
	return rl, nil
}

func parseBool(value string) (bool, bool) {
	switch value {
	case "on", "true", "yes", "1":
		return true, true
	case "off", "false", "no", "0":
		return false, true
	default:
		return false, false
	}
}
