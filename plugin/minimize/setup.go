package minimize

import (
	"encoding/json"
	"strconv"

	"github.com/coredns/caddy"
	"github.com/coredns/coredns/core/dnsserver"
	"github.com/coredns/coredns/plugin"
	"github.com/coredns/coredns/plugin/pkg/log"
)

// defaultRingCapacity is the number of audit records retained in the
// in-memory ring when no explicit "buffer" option is given.
const defaultRingCapacity = 1024

const auditTargetStdout = "stdout"

func init() { plugin.Register(pluginName, setup) }

// setupConfig holds the parsed Corefile configuration.
type setupConfig struct {
	config      Config
	ringSize    int
	auditTarget string
}

func setup(c *caddy.Controller) error {
	parsed, err := parseSetup(c)
	if err != nil {
		return plugin.Error(pluginName, err)
	}

	auditors := []Auditor{NewRingAuditor(parsed.ringSize)}

	switch parsed.auditTarget {
	case "":
		// Only the in-memory ring is attached; records are still returned by
		// Minimize and observable through tests and in-process callers.
	case auditTargetStdout:
		auditors = append(auditors, AuditorFunc(func(rec *AuditRecord) {
			line, marshalErr := json.Marshal(rec)
			if marshalErr != nil {
				log.Warningf("minimize: failed to encode audit record: %v", marshalErr)
				return
			}
			log.Info(string(line))
		}))
	default:
		fileAuditor, openErr := NewFileAuditor(parsed.auditTarget)
		if openErr != nil {
			return plugin.Error(pluginName, openErr)
		}
		c.OnShutdown(func() error { return fileAuditor.Close() })
		auditors = append(auditors, fileAuditor)
	}

	parsed.config.Auditor = MultiAuditor(auditors)
	minimizer := New(parsed.config)

	dnsserver.GetConfig(c).AddPlugin(func(next plugin.Handler) plugin.Handler {
		return &minimizeHandler{Next: next, min: minimizer}
	})
	return nil
}

// parseSetup parses the minimize Corefile stanza:
//
//	minimize [SUFFIX...] {
//	    internal SUFFIX...
//	    audit <stdout|PATH>
//	    buffer N
//	    compact-audit
//	    disable-default-internal
//	}
func parseSetup(c *caddy.Controller) (setupConfig, error) {
	parsed := setupConfig{ringSize: defaultRingCapacity}

	for c.Next() {
		// Arguments on the directive line are extra internal suffixes.
		parsed.config.InternalSuffixes = append(parsed.config.InternalSuffixes, optionArgs(c)...)

		for c.NextBlock() {
			switch c.Val() {
			case "internal":
				args := optionArgs(c)
				if len(args) == 0 {
					return parsed, c.ArgErr()
				}
				parsed.config.InternalSuffixes = append(parsed.config.InternalSuffixes, args...)

			case "audit":
				args := optionArgs(c)
				if len(args) != 1 {
					return parsed, c.ArgErr()
				}
				parsed.auditTarget = args[0]

			case "buffer":
				args := optionArgs(c)
				if len(args) != 1 {
					return parsed, c.ArgErr()
				}
				size, convErr := strconv.Atoi(args[0])
				if convErr != nil || size < 0 {
					return parsed, c.Errf("buffer must be a non-negative integer, got %q", args[0])
				}
				parsed.ringSize = size

			case "compact-audit":
				if len(optionArgs(c)) != 0 {
					return parsed, c.ArgErr()
				}
				parsed.config.CompactAudit = true

			case "disable-default-internal":
				if len(optionArgs(c)) != 0 {
					return parsed, c.ArgErr()
				}
				parsed.config.DisableDefaultInternal = true

			default:
				return parsed, c.Errf("unknown option %q", c.Val())
			}
		}
	}
	return parsed, nil
}

// optionArgs returns the arguments on the current option line, excluding any
// curly-brace tokens. The caddyfile dispenser exposes a closing "}" as a
// same-line argument for compact one-line blocks; real Corefiles normally put
// the brace on its own line, but filtering keeps parsing robust in both
// layouts and in test controllers.
func optionArgs(c *caddy.Controller) []string {
	raw := c.RemainingArgs()
	args := make([]string, 0, len(raw))
	for _, arg := range raw {
		if arg == "{" || arg == "}" {
			continue
		}
		args = append(args, arg)
	}
	return args
}
