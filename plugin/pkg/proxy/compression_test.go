package proxy

import (
	"context"
	"encoding/binary"
	"strings"
	"testing"
	"time"

	"github.com/coredns/coredns/plugin/pkg/dnstest"
	"github.com/coredns/coredns/plugin/pkg/transport"
	"github.com/coredns/coredns/plugin/test"
	"github.com/coredns/coredns/request"

	"github.com/miekg/dns"
)

func TestProxyRejectsOutOfBoundsCompressionPointer(t *testing.T) {
	server := dnstest.NewMultipleServer(func(w dns.ResponseWriter, r *dns.Msg) {
		wire, err := maliciousCompressionWire(t, r)
		if err != nil {
			t.Errorf("build malicious response: %v", err)
			return
		}
		if _, err := w.Write(wire); err != nil {
			t.Logf("write malicious response: %v", err)
		}
	})
	defer server.Close()

	for _, tc := range []struct {
		name     string
		protocol string
		options  Options
	}{
		{name: "udp", protocol: transport.DNS, options: Options{}},
		{name: "tcp", protocol: transport.DNS, options: Options{ForceTCP: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			proxy := NewProxy("compression-pointer-test", server.Addr, tc.protocol)
			proxy.readTimeout = time.Second
			proxy.Start(5 * time.Second)
			defer proxy.Stop()

			for attempt := range 10 {
				query := new(dns.Msg)
				query.SetQuestion("example.org.", dns.TypeA)
				req := request.Request{Req: query, W: &test.ResponseWriter{TCP: tc.options.ForceTCP}}

				response, _, _, err := proxy.Connect(context.Background(), req, tc.options)
				if err == nil {
					t.Fatalf("attempt %d: expected compression rejection, got response %+v", attempt, response)
				}
				if !strings.Contains(err.Error(), "unsafe DNS compression") {
					t.Fatalf("attempt %d: unexpected error %v", attempt, err)
				}
				if response != nil {
					t.Fatalf("attempt %d: expected nil response, got %+v", attempt, response)
				}
			}
		})
	}
}

func maliciousCompressionWire(t *testing.T, requestMessage *dns.Msg) ([]byte, error) {
	t.Helper()
	wire := make([]byte, 256)
	binary.BigEndian.PutUint16(wire[0:2], requestMessage.Id)
	wire[2] = 0x81
	wire[3] = 0x80
	binary.BigEndian.PutUint16(wire[4:6], 1)
	binary.BigEndian.PutUint16(wire[6:8], 1)

	offset := dnsHeaderSizeForTest
	offset, err := dns.PackDomainName(requestMessage.Question[0].Name, wire, offset, nil, false)
	if err != nil {
		return nil, err
	}
	binary.BigEndian.PutUint16(wire[offset:offset+2], dns.TypeA)
	offset += 2
	binary.BigEndian.PutUint16(wire[offset:offset+2], dns.ClassINET)
	offset += 2

	pointerOffset := offset
	wire[offset] = 0xC0
	wire[offset+1] = 0xFF
	offset += 2

	binary.BigEndian.PutUint16(wire[offset:offset+2], dns.TypeA)
	offset += 2
	binary.BigEndian.PutUint16(wire[offset:offset+2], dns.ClassINET)
	offset += 2
	binary.BigEndian.PutUint32(wire[offset:offset+4], 60)
	offset += 4
	binary.BigEndian.PutUint16(wire[offset:offset+2], 4)
	offset += 2
	copy(wire[offset:offset+4], []byte{192, 0, 2, 1})
	offset += 4

	if pointerOffset < dnsHeaderSizeForTest {
		t.Fatalf("invalid pointer offset %d", pointerOffset)
	}
	return wire[:offset], nil
}

const dnsHeaderSizeForTest = 12
