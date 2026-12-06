package caaauth

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/coredns/caddy"
)

func TestSetupDefault(t *testing.T) {
	c := caddy.NewTestController("dns", "caaauth")
	if err := setup(c); err != nil {
		t.Fatalf("default setup failed: %v", err)
	}
}

func TestSetupFullOptions(t *testing.T) {
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	alertPath := filepath.Join(t.TempDir(), "alerts.jsonl")
	zonePath := writeTempZone(t, testZone)
	corefile := "caaauth line-domain.example letsencrypt.org {\n" +
		"	authorize example.com letsencrypt.org pki.goog\n" +
		"	wildcard example.com wild-ca.example\n" +
		"	caa-zone " + zonePath + "\n" +
		"	default-action allow\n" +
		"	audit " + auditPath + "\n" +
		"	alert " + alertPath + "\n" +
		"	buffer 64\n" +
		"	alert-buffer 32\n" +
		"	check-code 65010\n" +
		"}"

	c := caddy.NewTestController("dns", corefile)
	if err := setup(c); err != nil {
		t.Fatalf("full setup failed: %v", err)
	}
	if _, err := os.Stat(auditPath); err != nil {
		t.Errorf("audit file was not created: %v", err)
	}
	if _, err := os.Stat(alertPath); err != nil {
		t.Errorf("alert file was not created: %v", err)
	}

	parsed, err := parseSetup(caddy.NewTestController("dns", corefile))
	if err != nil {
		t.Fatalf("parseSetup failed: %v", err)
	}
	if parsed.defaultAction != DefaultActionAllow {
		t.Errorf("defaultAction = %q", parsed.defaultAction)
	}
	if parsed.checkBuffer != 64 || parsed.alertBuffer != 32 {
		t.Errorf("buffers = %d/%d", parsed.checkBuffer, parsed.alertBuffer)
	}
	if parsed.checkCode != 65010 {
		t.Errorf("checkCode = %d", parsed.checkCode)
	}
	if len(parsed.auditTargets) != 1 || parsed.auditTargets[0] != auditPath {
		t.Errorf("auditTargets = %v", parsed.auditTargets)
	}
	if len(parsed.alertTargets) != 1 || parsed.alertTargets[0] != alertPath {
		t.Errorf("alertTargets = %v", parsed.alertTargets)
	}
	// Directive-line shorthand plus explicit block entries plus zone records.
	if row, kind := parsed.table.Lookup("line-domain.example"); kind != MatchExact ||
		!row.Issue.Contains("letsencrypt.org") {
		t.Errorf("directive-line entry missing: kind=%s row=%+v", kind, row)
	}
	if row, _ := parsed.table.Lookup("example.com"); row == nil ||
		!row.Issue.Contains("pki.goog") || !row.IssueWild.Contains("wild-ca.example") {
		t.Errorf("block entries missing: %+v", row)
	}
	if row, _ := parsed.table.Lookup("conflict.example.com"); row == nil || !row.Conflict {
		t.Errorf("zone CAA records not loaded: %+v", row)
	}
}

func TestSetupStdoutTargets(t *testing.T) {
	c := caddy.NewTestController("dns", `caaauth {
		audit stdout
		alert stdout
	}`)
	if err := setup(c); err != nil {
		t.Fatalf("stdout setup failed: %v", err)
	}
}

func TestSetupInvalidStanzas(t *testing.T) {
	cases := map[string]string{
		"unknown option":         `caaauth { bogus }`,
		"authorize no CA":        `caaauth { authorize example.com }`,
		"wildcard no CA":         `caaauth { wildcard example.com }`,
		"bad default action":     `caaauth { default-action maybe }`,
		"default action args":    `caaauth { default-action deny extra }`,
		"audit missing target":   `caaauth { audit }`,
		"alert too many args":    `caaauth { alert stdout extra }`,
		"buffer not integer":     `caaauth { buffer lots }`,
		"buffer negative":        `caaauth { buffer -1 }`,
		"alert buffer bad":       `caaauth { alert-buffer 1.5 }`,
		"check code too large":   `caaauth { check-code 70000 }`,
		"check code not number":  `caaauth { check-code abc }`,
		"caa zone missing file":  `caaauth { caa-zone /nonexistent/caa.zone }`,
		"caa zone too many args": `caaauth { caa-zone a.zone origin extra }`,
	}
	for name, corefile := range cases {
		t.Run(name, func(t *testing.T) {
			c := caddy.NewTestController("dns", corefile)
			if err := setup(c); err == nil {
				t.Fatalf("expected setup error for %q", corefile)
			}
		})
	}
}

func TestSetupBadAuditPath(t *testing.T) {
	c := caddy.NewTestController("dns", `caaauth { audit /nonexistent/dir/audit.jsonl }`)
	if err := setup(c); err == nil {
		t.Fatal("expected error when audit path cannot be opened")
	}
}

func TestSetupBadAlertPath(t *testing.T) {
	c := caddy.NewTestController("dns", `caaauth { alert /nonexistent/dir/alerts.jsonl }`)
	if err := setup(c); err == nil {
		t.Fatal("expected error when alert path cannot be opened")
	}
}
