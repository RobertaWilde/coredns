package proxy

import (
	"fmt"

	"github.com/coredns/coredns/plugin/pkg/compression"

	"github.com/miekg/dns"
)

// readGuardedResponse reads one DNS response frame, validates its compression
// pointer graph before decoding, and unpacks it. It is used for requests that
// were packed without TSIG and therefore have no request MAC to replay.
func readGuardedResponse(conn *dns.Conn) (*dns.Msg, error) {
	wire, err := conn.ReadMsgHeader(nil)
	if err != nil {
		return nil, err
	}

	report := compression.Default().CheckMessage(wire)
	if !report.Valid() && report.IsPointerViolation() {
		return nil, fmt.Errorf("proxy: unsafe DNS compression: %w", report.Result)
	}

	message := new(dns.Msg)
	if err := message.Unpack(wire); err != nil {
		return message, err
	}

	if tsig := message.IsTsig(); tsig != nil {
		if conn.TsigProvider != nil {
			if err := dns.TsigVerifyWithProvider(wire, conn.TsigProvider, "", false); err != nil {
				return message, err
			}
			return message, nil
		}
		// The forward proxy constructs client connections without TSIG keys.
		// Fail closed if an upstream nevertheless returns a TSIG record.
		return message, dns.ErrSecret
	}

	return message, nil
}
