package test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coredns/coredns/plugin/caaauth"

	"github.com/miekg/dns"
)

// caaCheckPayload is the JSON body carried in the EDNS(0) LOCAL option.
type caaCheckPayload struct {
	Domain   string `json:"domain"`
	CA       string `json:"ca"`
	Issuer   string `json:"issuer,omitempty"`
	Wildcard bool   `json:"wildcard,omitempty"`
}

// queryCAAAuthCheck sends a caaauth authorization-check query over UDP with
// the JSON request in a private EDNS(0) LOCAL option and returns the reply.
func queryCAAAuthCheck(t *testing.T, server string, code uint16, payload caaCheckPayload) *dns.Msg {
	t.Helper()
	data, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal check payload: %v", err)
	}
	req := new(dns.Msg)
	req.SetQuestion("caa-check.example.", dns.TypeTXT)
	req.SetEdns0(4096, false)
	req.IsEdns0().Option = append(req.IsEdns0().Option, &dns.EDNS0_LOCAL{Code: code, Data: data})

	client := &dns.Client{Net: "udp", Timeout: 5 * time.Second}
	resp, _, err := client.Exchange(req, server)
	if err != nil {
		t.Fatalf("CAA auth check query to %s failed: %v", server, err)
	}
	return resp
}

func verdictText(t *testing.T, resp *dns.Msg) string {
	t.Helper()
	if len(resp.Answer) != 1 {
		t.Fatalf("expected 1 TXT verdict, got rcode=%s answer=%+v", dns.RcodeToString[resp.Rcode], resp.Answer)
	}
	txt, ok := resp.Answer[0].(*dns.TXT)
	if !ok {
		t.Fatalf("verdict answer is %T, want *dns.TXT", resp.Answer[0])
	}
	return strings.Join(txt.Txt, "")
}

// TestCAAAuthPluginEndToEnd boots a real CoreDNS with the caaauth plugin,
// drives the EDNS check protocol over UDP and verifies verdicts, wire rcode,
// the JSONL audit table records and the violation alert trail.
func TestCAAAuthPluginEndToEnd(t *testing.T) {
	dir := t.TempDir()
	auditPath := filepath.Join(dir, "caa-audit.jsonl")
	alertPath := filepath.Join(dir, "caa-violations.jsonl")
	zonePath := filepath.Join(dir, "caa.zone")

	zoneContent := "$ORIGIN caa-zone.test.\n$TTL 3600\n" +
		"empty IN CAA 0 issue \";\"\n"
	if err := os.WriteFile(zonePath, []byte(zoneContent), 0o644); err != nil {
		t.Fatalf("write zone: %v", err)
	}

	corefile := `.:0 {
	bind 127.0.0.1
	caaauth {
		authorize example.com letsencrypt.org pki.goog
		wildcard example.com wild-ca.example
		caa-zone ` + zonePath + ` caa-zone.test.
		default-action deny
		audit ` + auditPath + `
		alert ` + alertPath + `
		buffer 256
		alert-buffer 256
		check-code 65001
	}
}
`

	instance, udp, _, err := CoreDNSServerAndPorts(corefile)
	if err != nil {
		t.Fatalf("start CoreDNS: %v", err)
	}
	defer instance.Stop()

	checks := []struct {
		name        string
		payload     caaCheckPayload
		wantRcode   int
		wantVerdict string
		wantReason  string
	}{
		{
			name:        "allowed ancestor inheritance",
			payload:     caaCheckPayload{Domain: "www.example.com", CA: "letsencrypt.org"},
			wantRcode:   dns.RcodeSuccess,
			wantVerdict: "verdict=allow",
			wantReason:  "reason=allow",
		},
		{
			name:        "allowed second CA in multi-CA set",
			payload:     caaCheckPayload{Domain: "example.com", CA: "pki.goog"},
			wantRcode:   dns.RcodeSuccess,
			wantVerdict: "verdict=allow",
			wantReason:  "reason=allow",
		},
		{
			name:        "wildcard allowed via issuewild",
			payload:     caaCheckPayload{Domain: "*.example.com", CA: "wild-ca.example"},
			wantRcode:   dns.RcodeSuccess,
			wantVerdict: "verdict=allow",
			wantReason:  "reason=allow",
		},
		{
			name:        "denied unlisted CA in multi-CA domain",
			payload:     caaCheckPayload{Domain: "example.com", CA: "rogue-ca.example"},
			wantRcode:   dns.RcodeRefused,
			wantVerdict: "verdict=deny",
			wantReason:  "reason=ca-not-authorized",
		},
		{
			name:        "denied wildcard CA",
			payload:     caaCheckPayload{Domain: "*.example.com", CA: "rogue-ca.example"},
			wantRcode:   dns.RcodeRefused,
			wantVerdict: "verdict=deny",
			wantReason:  "reason=wildcard-ca-not-authorized",
		},
		{
			name:        "denied missing record",
			payload:     caaCheckPayload{Domain: "nonexistent.example.net", CA: "any-ca.example"},
			wantRcode:   dns.RcodeRefused,
			wantVerdict: "verdict=deny",
			wantReason:  "reason=record-missing",
		},
		{
			name:        "denied empty CAA record from zone file",
			payload:     caaCheckPayload{Domain: "empty.caa-zone.test", CA: "letsencrypt.org"},
			wantRcode:   dns.RcodeRefused,
			wantVerdict: "verdict=deny",
			wantReason:  "reason=empty-authorization",
		},
	}

	for _, tc := range checks {
		t.Run(tc.name, func(t *testing.T) {
			resp := queryCAAAuthCheck(t, udp, 65001, tc.payload)
			if resp.Rcode != tc.wantRcode {
				t.Fatalf("rcode = %s, want %s; verdict=%s",
					dns.RcodeToString[resp.Rcode], dns.RcodeToString[tc.wantRcode], verdictText(t, resp))
			}
			verdict := verdictText(t, resp)
			if !strings.Contains(verdict, tc.wantVerdict) || !strings.Contains(verdict, tc.wantReason) {
				t.Fatalf("verdict %q does not contain %q and %q", verdict, tc.wantVerdict, tc.wantReason)
			}
		})
	}

	// The violation alert JSONL must contain every denial reason.
	alertBytes, err := os.ReadFile(alertPath)
	if err != nil {
		t.Fatalf("read alert file: %v", err)
	}
	alertLines := strings.Split(strings.TrimSpace(string(alertBytes)), "\n")
	if len(alertLines) != len(checks)-3 { // 4 denials
		t.Fatalf("expected %d alert lines (4 denials), got %d: %s", len(checks)-3, len(alertLines), alertBytes)
	}
	alertReasons := map[string]bool{}
	for _, line := range alertLines {
		var event caaauth.ViolationEvent
		if err := json.Unmarshal([]byte(line), &event); err != nil {
			t.Fatalf("alert line not valid JSON: %q: %v", line, err)
		}
		alertReasons[event.Reason] = true
	}
	for _, reason := range []string{
		"ca-not-authorized", "wildcard-ca-not-authorized",
		"record-missing", "empty-authorization",
	} {
		if !alertReasons[reason] {
			t.Errorf("alert trail missing reason %q; got %v", reason, alertReasons)
		}
	}

	// The audit JSONL must hold the structural domain/allowed-CA/request rows.
	auditBytes, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatalf("read audit file: %v", err)
	}
	var foundAllowed bool
	for _, line := range strings.Split(strings.TrimSpace(string(auditBytes)), "\n") {
		var record caaauth.CheckRecord
		if err := json.Unmarshal([]byte(line), &record); err != nil {
			t.Fatalf("audit line not valid JSON: %q: %v", line, err)
		}
		if record.Domain == "www.example.com" && record.Decision.Allowed {
			foundAllowed = true
			joined := strings.Join(record.AllowedCAs, ",")
			if !strings.Contains(joined, "letsencrypt.org") || !strings.Contains(joined, "pki.goog") {
				t.Errorf("audit allowed set wrong: %v", record.AllowedCAs)
			}
			if record.Request.CA != "letsencrypt.org" {
				t.Errorf("audit request CA wrong: %+v", record.Request)
			}
		}
	}
	if !foundAllowed {
		t.Fatalf("audit trail missing allowed www.example.com record:\n%s", auditBytes)
	}
}

// TestCAAAuthPassthrough verifies ordinary DNS queries still flow through the
// chain when no check option is present (the plugin is transparent).
func TestCAAAuthPassthrough(t *testing.T) {
	corefile := `.:0 {
	bind 127.0.0.1
	template IN A passthrough.example {
		match ^passthrough[.]example[.]$
		answer "{{ .Name }} 30 IN A 203.0.113.42"
	}
	caaauth {
		authorize example.com letsencrypt.org
	}
}
`
	instance, udp, _, err := CoreDNSServerAndPorts(corefile)
	if err != nil {
		t.Fatalf("start CoreDNS: %v", err)
	}
	defer instance.Stop()

	req := new(dns.Msg)
	req.SetQuestion("passthrough.example.", dns.TypeA)
	client := &dns.Client{Net: "udp", Timeout: 5 * time.Second}
	resp, _, err := client.Exchange(req, udp)
	if err != nil {
		t.Fatalf("ordinary query failed: %v", err)
	}
	if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 1 {
		t.Fatalf("passthrough response wrong: rcode=%s answer=%+v", dns.RcodeToString[resp.Rcode], resp.Answer)
	}
	a, ok := resp.Answer[0].(*dns.A)
	if !ok || a.A.String() != "203.0.113.42" {
		t.Fatalf("unexpected answer: %+v", resp.Answer[0])
	}
}
