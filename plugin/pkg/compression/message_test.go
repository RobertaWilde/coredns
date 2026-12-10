package compression_test

import (
	"testing"

	"github.com/coredns/coredns/plugin/pkg/compression"
	"github.com/miekg/dns"
)

func TestCheckMessageRejectsCraftedResponse(t *testing.T) {
	for _, kind := range []compression.Kind{compression.KindCycle, compression.KindOutOfBounds} {
		t.Run(string(kind), func(t *testing.T) {
			wire := buildMalformedResponse(t, kind)
			metrics := compression.NewMetrics()
			guard := compression.New(compression.Options{Metrics: metrics})

			report := guard.CheckMessage(wire)
			if report.Valid() {
				t.Fatalf("CheckMessage accepted %s response: %+v", kind, report.Result)
			}
			if report.Kind != kind {
				t.Fatalf("Kind = %q, want %q; result=%+v", report.Kind, kind, report.Result)
			}
			if report.NamesChecked < 2 {
				t.Fatalf("NamesChecked = %d, want question and answer owner", report.NamesChecked)
			}
			if snapshot := metrics.Snapshot(); snapshot.Rejections != 1 {
				t.Fatalf("Rejections = %d, want 1: %+v", snapshot.Rejections, snapshot.ByReason)
			}

			message := new(dns.Msg)
			if err := message.Unpack(wire); err == nil {
				t.Fatal("miekg/dns unexpectedly accepted crafted compression response")
			}
		})
	}
}

func TestCheckMessageAcceptsRealisticCompressedResponses(t *testing.T) {
	tests := []struct {
		name      string
		rr        dns.RR
		wantNames int
	}{
		{
			name: "CNAME",
			rr: &dns.CNAME{
				Hdr:    dns.RR_Header{Name: "www.example.com.", Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60},
				Target: "example.com.",
			},
			wantNames: 3,
		},
		{
			name: "NS",
			rr: &dns.NS{
				Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: 60},
				Ns:  "ns1.example.com.",
			},
			wantNames: 3,
		},
		{
			name: "MX",
			rr: &dns.MX{
				Hdr:        dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeMX, Class: dns.ClassINET, Ttl: 60},
				Preference: 10,
				Mx:         "mail.example.com.",
			},
			wantNames: 3,
		},
		{
			name: "SOA",
			rr: &dns.SOA{
				Hdr:     dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 60},
				Ns:      "ns1.example.com.",
				Mbox:    "admin.example.com.",
				Serial:  2026121101,
				Refresh: 3600,
				Retry:   600,
				Expire:  86400,
				Minttl:  300,
			},
			wantNames: 4,
		},
		{
			name: "SRV",
			rr: &dns.SRV{
				Hdr:      dns.RR_Header{Name: "_sip._tcp.example.com.", Rrtype: dns.TypeSRV, Class: dns.ClassINET, Ttl: 60},
				Priority: 10,
				Weight:   20,
				Port:     5060,
				Target:   "sip.example.com.",
			},
			wantNames: 3,
		},
		{
			name: "NAPTR",
			rr: &dns.NAPTR{
				Hdr:         dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeNAPTR, Class: dns.ClassINET, Ttl: 60},
				Order:       100,
				Preference:  10,
				Flags:       "S",
				Service:     "SIP+D2U",
				Regexp:      "",
				Replacement: "sip.example.com.",
			},
			wantNames: 3,
		},
		{
			name: "RRSIG signer",
			rr: &dns.RRSIG{
				Hdr:         dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeRRSIG, Class: dns.ClassINET, Ttl: 60},
				TypeCovered: dns.TypeA,
				Algorithm:   13,
				Labels:      2,
				OrigTtl:     60,
				Expiration:  2000000000,
				Inception:   1999999999,
				KeyTag:      1234,
				SignerName:  "example.com.",
				Signature:   "AA==",
			},
			wantNames: 3,
		},
		{
			name: "SVCB target",
			rr: &dns.SVCB{
				Hdr:      dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeSVCB, Class: dns.ClassINET, Ttl: 60},
				Priority: 1,
				Target:   "svcb.example.com.",
			},
			wantNames: 3,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			request := new(dns.Msg)
			request.SetQuestion("example.com.", dns.TypeA)
			response := new(dns.Msg)
			response.SetReply(request)
			response.Compress = true
			response.Answer = []dns.RR{tc.rr}

			wire, err := response.Pack()
			if err != nil {
				t.Fatalf("Pack response: %v", err)
			}

			report := compression.CheckMessage(wire)
			if !report.Valid() {
				t.Fatalf("CheckMessage rejected valid compressed response: %+v", report.Result)
			}
			if report.RecordsChecked != 1 {
				t.Fatalf("RecordsChecked = %d, want 1", report.RecordsChecked)
			}
			if report.NamesChecked != tc.wantNames {
				t.Fatalf("NamesChecked = %d, want %d", report.NamesChecked, tc.wantNames)
			}

			unpacked := new(dns.Msg)
			if err := unpacked.Unpack(wire); err != nil {
				t.Fatalf("dns.Msg.Unpack: %v", err)
			}
			if len(unpacked.Answer) != 1 {
				t.Fatalf("Answer length = %d, want 1", len(unpacked.Answer))
			}
		})
	}
}

func TestCheckMessageShortHeader(t *testing.T) {
	report := compression.CheckMessage([]byte{0, 1, 2})
	if report.Valid() || report.Kind != compression.KindOutOfBounds {
		t.Fatalf("unexpected report: %+v", report)
	}
}
