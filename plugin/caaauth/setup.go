package caaauth

import (
	"encoding/json"
	"strconv"

	"github.com/coredns/caddy"
	"github.com/coredns/coredns/core/dnsserver"
	"github.com/coredns/coredns/plugin"
	"github.com/coredns/coredns/plugin/pkg/log"
)

const (
	defaultCheckBuffer = 1024
	defaultAlertBuffer = 1024
	auditTargetStdout  = "stdout"
)

func init() { plugin.Register(pluginName, setup) }

// setupConfig holds the parsed Corefile configuration.
type setupConfig struct {
	table         *AuthorizationTable
	defaultAction string
	auditTargets  []string
	alertTargets  []string
	checkBuffer   int
	alertBuffer   int
	checkCode     uint16
}

func setup(c *caddy.Controller) error {
	parsed, err := parseSetup(c)
	if err != nil {
		return plugin.Error(pluginName, err)
	}

	checkSinks := []CheckSink{NewRingCheckSink(parsed.checkBuffer)}
	for _, target := range parsed.auditTargets {
		if target == auditTargetStdout {
			checkSinks = append(checkSinks, CheckSinkFunc(func(record *CheckRecord) {
				line, marshalErr := json.Marshal(record)
				if marshalErr != nil {
					log.Warningf("caaauth: failed to encode check record: %v", marshalErr)
					return
				}
				log.Info(string(line))
			}))
			continue
		}
		fileSink, openErr := NewFileCheckSink(target)
		if openErr != nil {
			return plugin.Error(pluginName, openErr)
		}
		c.OnShutdown(func() error { return fileSink.Close() })
		checkSinks = append(checkSinks, fileSink)
	}

	alerters := []Alerter{NewRingAlerter(parsed.alertBuffer), LogAlerter{}}
	for _, target := range parsed.alertTargets {
		if target == auditTargetStdout {
			alerters = append(alerters, NewJSONLAlerter(logWriter{}))
			continue
		}
		fileAlerter, openErr := NewFileAlerter(target)
		if openErr != nil {
			return plugin.Error(pluginName, openErr)
		}
		c.OnShutdown(func() error { return fileAlerter.Close() })
		alerters = append(alerters, fileAlerter)
	}

	guard := NewGuard(Config{
		Table:         parsed.table,
		DefaultAction: parsed.defaultAction,
		Checks:        MultiCheckSink(checkSinks),
		Alerts:        MultiAlerter(alerters),
	})
	tableDomains.Set(float64(parsed.table.Len()))

	code := parsed.checkCode
	dnsserver.GetConfig(c).AddPlugin(func(next plugin.Handler) plugin.Handler {
		return &caaauthHandler{Next: next, guard: guard, checkCode: code}
	})
	return nil
}

// logWriter adapts the CoreDNS logger to an io.Writer for JSONL stdout
// alert output; each written line is emitted as a warning log.
type logWriter struct{}

func (logWriter) Write(p []byte) (int, error) {
	log.Warningf("caaauth alert: %s", string(p))
	return len(p), nil
}

// parseSetup parses the caaauth Corefile stanza:
//
//	caaauth [DOMAIN CA...] {
//	    authorize DOMAIN CA...
//	    wildcard DOMAIN CA...
//	    caa-zone PATH [ORIGIN]
//	    default-action allow|deny
//	    audit stdout|PATH
//	    alert stdout|PATH
//	    buffer N
//	    alert-buffer N
//	    check-code CODE
//	}
func parseSetup(c *caddy.Controller) (setupConfig, error) {
	parsed := setupConfig{
		table:         NewTable(),
		defaultAction: DefaultActionDeny,
		checkBuffer:   defaultCheckBuffer,
		alertBuffer:   defaultAlertBuffer,
		checkCode:     DefaultCheckOptionCode,
	}

	for c.Next() {
		// Directive-line shorthand: "caaauth example.com letsencrypt.org pki.goog".
		if args := optionArgs(c); len(args) > 0 {
			domain := args[0]
			for _, ca := range args[1:] {
				parsed.table.AddIssueCA(domain, ca, "corefile")
			}
		}

		for c.NextBlock() {
			switch c.Val() {
			case "authorize":
				args := optionArgs(c)
				if len(args) < 2 {
					return parsed, c.Errf("authorize requires DOMAIN and at least one CA: authorize DOMAIN CA...")
				}
				domain := args[0]
				for _, ca := range args[1:] {
					parsed.table.AddIssueCA(domain, ca, "corefile")
				}

			case "wildcard":
				args := optionArgs(c)
				if len(args) < 2 {
					return parsed, c.Errf("wildcard requires DOMAIN and at least one CA: wildcard DOMAIN CA...")
				}
				domain := args[0]
				for _, ca := range args[1:] {
					parsed.table.AddIssueWildCA(domain, ca, "corefile")
				}

			case "caa-zone":
				args := optionArgs(c)
				if len(args) < 1 || len(args) > 2 {
					return parsed, c.ArgErr()
				}
				origin := "."
				if len(args) == 2 {
					origin = args[1]
				}
				if _, err := parsed.table.LoadCAZoneFile(args[0], origin); err != nil {
					return parsed, c.Errf("load CAA zone %q: %v", args[0], err)
				}

			case "default-action":
				args := optionArgs(c)
				if len(args) != 1 || (args[0] != DefaultActionAllow && args[0] != DefaultActionDeny) {
					return parsed, c.Errf("default-action must be %q or %q", DefaultActionAllow, DefaultActionDeny)
				}
				parsed.defaultAction = args[0]

			case "audit":
				args := optionArgs(c)
				if len(args) != 1 {
					return parsed, c.ArgErr()
				}
				parsed.auditTargets = append(parsed.auditTargets, args[0])

			case "alert":
				args := optionArgs(c)
				if len(args) != 1 {
					return parsed, c.ArgErr()
				}
				parsed.alertTargets = append(parsed.alertTargets, args[0])

			case "buffer":
				args := optionArgs(c)
				if len(args) != 1 {
					return parsed, c.ArgErr()
				}
				size, err := strconv.Atoi(args[0])
				if err != nil || size < 0 {
					return parsed, c.Errf("buffer must be a non-negative integer, got %q", args[0])
				}
				parsed.checkBuffer = size

			case "alert-buffer":
				args := optionArgs(c)
				if len(args) != 1 {
					return parsed, c.ArgErr()
				}
				size, err := strconv.Atoi(args[0])
				if err != nil || size < 0 {
					return parsed, c.Errf("alert-buffer must be a non-negative integer, got %q", args[0])
				}
				parsed.alertBuffer = size

			case "check-code":
				args := optionArgs(c)
				if len(args) != 1 {
					return parsed, c.ArgErr()
				}
				code, err := strconv.ParseUint(args[0], 10, 16)
				if err != nil {
					return parsed, c.Errf("check-code must be a uint16, got %q: %v", args[0], err)
				}
				parsed.checkCode = uint16(code)

			default:
				return parsed, c.Errf("unknown option %q", c.Val())
			}
		}
	}
	return parsed, nil
}

// optionArgs returns the arguments on the current option line, filtering
// stray curly-brace tokens that the caddy dispenser may expose for compact
// one-line blocks.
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
