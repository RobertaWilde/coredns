package minimize

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/coredns/caddy"
)

func TestSetupDefault(t *testing.T) {
	c := caddy.NewTestController("dns", "minimize")
	if err := setup(c); err != nil {
		t.Fatalf("expected default setup to succeed, got: %v", err)
	}
}

func TestSetupFullOptions(t *testing.T) {
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	corefile := "minimize .inline.internal {\n" +
		"	internal corp.internal enterprise.corp\n" +
		"	audit " + auditPath + "\n" +
		"	buffer 64\n" +
		"	compact-audit\n" +
		"	disable-default-internal\n" +
		"}\n"

	c := caddy.NewTestController("dns", corefile)
	if err := setup(c); err != nil {
		t.Fatalf("expected full setup to succeed, got: %v", err)
	}

	if _, err := os.Stat(auditPath); err != nil {
		t.Fatalf("audit file was not created: %v", err)
	}

	// Parser-level assertions on an equivalent stanza.
	pc := caddy.NewTestController("dns", `minimize .arg.internal {
		internal corp.internal
		audit stdout
		buffer 128
	}`)
	parsed, err := parseSetup(pc)
	if err != nil {
		t.Fatalf("parseSetup failed: %v", err)
	}
	if parsed.ringSize != 128 {
		t.Errorf("ringSize = %d, want 128", parsed.ringSize)
	}
	if parsed.auditTarget != "stdout" {
		t.Errorf("auditTarget = %q, want stdout", parsed.auditTarget)
	}
	wantSuffixes := []string{".arg.internal", "corp.internal"}
	if len(parsed.config.InternalSuffixes) != len(wantSuffixes) {
		t.Fatalf("InternalSuffixes = %v, want %v", parsed.config.InternalSuffixes, wantSuffixes)
	}
	for i, want := range wantSuffixes {
		if parsed.config.InternalSuffixes[i] != want {
			t.Errorf("suffix[%d] = %q, want %q", i, parsed.config.InternalSuffixes[i], want)
		}
	}
}

func TestSetupInvalidStanzas(t *testing.T) {
	cases := map[string]string{
		"unknown option":         `minimize { bogus }`,
		"audit missing target":   `minimize { audit }`,
		"audit too many args":    `minimize { audit stdout extra }`,
		"buffer not integer":     `minimize { buffer lots }`,
		"buffer negative":        `minimize { buffer -1 }`,
		"internal no args":       `minimize { internal }`,
		"boolean with args":      `minimize { compact-audit yes }`,
		"default flag with args": `minimize { disable-default-internal yes }`,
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
	corefile := `minimize { audit /nonexistent/dir/audit.jsonl }`
	c := caddy.NewTestController("dns", corefile)
	if err := setup(c); err == nil {
		t.Fatal("expected error when audit path cannot be opened")
	}
}
