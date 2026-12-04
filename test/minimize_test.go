package test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coredns/coredns/plugin/minimize"

	"github.com/miekg/dns"
)

// queryUDP sends a TypeA query to server (host:port) and returns the response.
func queryMinimizeUDP(t *testing.T, server, name string) *dns.Msg {
	t.Helper()
	req := new(dns.Msg)
	req.SetQuestion(name, dns.TypeA)
	client := &dns.Client{Net: "udp", Timeout: 3 * time.Second}
	resp, _, err := client.Exchange(req, server)
	if err != nil {
		t.Fatalf("DNS query to %s for %s failed: %v", server, name, err)
	}
	return resp
}

// assertResponseClean fails if any record in resp carries an internal or
// otherwise stuffed domain name.
func assertResponseHasNoNames(t *testing.T, resp *dns.Msg, forbidden ...string) {
	t.Helper()
	var sb strings.Builder
	for _, section := range [][]dns.RR{resp.Answer, resp.Ns, resp.Extra} {
		for _, rr := range section {
			sb.WriteString(rr.String())
			sb.WriteByte('\n')
		}
	}
	all := sb.String()
	for _, name := range forbidden {
		if strings.Contains(all, name) {
			t.Fatalf("response still contains forbidden name %q; full response:\n%s", name, all)
		}
	}
}

// TestMinimizePluginEndToEnd boots CoreDNS with a template backend that stuffs
// internal-domain records into ADDITIONAL and verifies over real UDP that the
// wire response is minimized and the JSONL audit trail records the
// query/allowed-set/trimmed-items structure.
func TestMinimizePluginEndToEnd(t *testing.T) {
	auditPath := filepath.Join(t.TempDir(), "minimize-audit.jsonl")
	corefile := `.:0 {
	bind 127.0.0.1
	template IN A app.example.com {
		match ^app[.]example[.]com[.]$
		answer "{{ .Name }} 30 IN A 203.0.113.10"
		additional "db.internal.corp. 60 IN A 10.1.2.3"
		additional "cache.internal.corp. 60 IN A 10.1.2.4"
		additional "stuffed.example.net. 60 IN A 198.51.100.9"
	}
	minimize {
		internal internal.corp
		audit ` + auditPath + `
		buffer 256
	}
}
`

	instance, udp, _, err := CoreDNSServerAndPorts(corefile)
	if err != nil {
		t.Fatalf("start CoreDNS: %v", err)
	}
	defer instance.Stop()

	resp := queryMinimizeUDP(t, udp, "app.example.com.")
	if resp.Rcode != dns.RcodeSuccess {
		t.Fatalf("expected NOERROR, got %s", dns.RcodeToString[resp.Rcode])
	}
	if len(resp.Answer) != 1 {
		t.Fatalf("expected exactly 1 answer record, got %d: %v", len(resp.Answer), resp.Answer)
	}
	answer, ok := resp.Answer[0].(*dns.A)
	if !ok || answer.A.String() != "203.0.113.10" {
		t.Fatalf("answer semantics changed: %v", resp.Answer[0])
	}
	assertResponseHasNoNames(t, resp, "internal.corp", "stuffed.example.net")

	// The audit file must contain at least one JSONL audit record with the
	// required query / allowed / trimmed structure and the trimmed content.
	auditBytes, readErr := os.ReadFile(auditPath)
	if readErr != nil {
		t.Fatalf("read audit file: %v", readErr)
	}
	lines := strings.Split(strings.TrimSpace(string(auditBytes)), "\n")
	if len(lines) == 0 || lines[0] == "" {
		t.Fatalf("audit file %s is empty", auditPath)
	}

	var found *minimize.AuditRecord
	for _, line := range lines {
		var rec minimize.AuditRecord
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("audit line is not valid JSON: %q: %v", line, err)
		}
		if rec.Query.Name == "app.example.com." && rec.Query.Type == dns.TypeA {
			found = &rec
			break
		}
	}
	if found == nil {
		t.Fatalf("no audit record for app.example.com/A in %d lines", len(lines))
	}
	if len(found.Allowed) != 1 || found.Allowed[0].Name != "app.example.com." {
		t.Fatalf("unexpected allowed set: %+v", found.Allowed)
	}
	if len(found.Trimmed) != 3 {
		t.Fatalf("expected 3 trimmed items, got %d: %+v", len(found.Trimmed), found.Trimmed)
	}
	leaked := map[string]bool{}
	hasInternalData := false
	for _, item := range found.Trimmed {
		if item.Leak {
			leaked[item.Name] = true
			if item.Match != "internal.corp" {
				t.Errorf("unexpected leak match %q for %s", item.Match, item.Name)
			}
		}
		if strings.Contains(item.Data, "10.1.2.") {
			hasInternalData = true
		}
	}
	if !leaked["db.internal.corp."] || !leaked["cache.internal.corp."] {
		t.Fatalf("both internal records must be flagged as leaks: %v", leaked)
	}
	if !hasInternalData {
		t.Errorf("trimmed audit items must carry the removed RR content (IP)")
	}
	if len(found.Leaks) != 2 {
		t.Fatalf("expected 2 leak events, got %+v", found.Leaks)
	}
}

// TestMinimizeComposesWithCache verifies the plugin chain compatibility: with
// cache enabled (outer plugin), repeated queries still return the preserved
// answer and never the leaked additional records.
func TestMinimizeComposesWithCache(t *testing.T) {
	corefile := `.:0 {
	bind 127.0.0.1
	cache 30
	template IN A cached.example.com {
		match ^cached[.]example[.]com[.]$
		answer "{{ .Name }} 30 IN A 203.0.113.20"
		additional "secret.internal.corp. 60 IN A 10.2.3.4"
	}
	minimize {
		internal internal.corp
		buffer 16
	}
}
`
	instance, udp, _, err := CoreDNSServerAndPorts(corefile)
	if err != nil {
		t.Fatalf("start CoreDNS: %v", err)
	}
	defer instance.Stop()

	for i := 0; i < 3; i++ {
		resp := queryMinimizeUDP(t, udp, "cached.example.com.")
		if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 1 {
			t.Fatalf("iteration %d: unexpected response %+v", i, resp)
		}
		assertResponseHasNoNames(t, resp, "internal.corp")
	}
}
