package compression

import "fmt"

// Kind identifies the high-level compression-pointer verdict.
type Kind string

const (
	// KindValid means the name uses a legal backward compression chain.
	KindValid Kind = "valid"

	// KindForwardPointer means a pointer references an offset at or after
	// the pointer itself, which is not a prior occurrence as required by
	// RFC 1035 section 4.1.4.
	KindForwardPointer Kind = "forward_pointer"

	// KindCycle means pointer traversal returned to an offset already visited.
	KindCycle Kind = "cycle_pointer"

	// KindOutOfBounds means a name or pointer references bytes outside the
	// supplied wire message.
	KindOutOfBounds Kind = "out_of_bounds"

	// KindMalformed covers truncation, reserved label types, excessive name
	// length, and the hard pointer-chain cap.
	KindMalformed Kind = "malformed"
)

// Machine-readable rejection reasons.
const (
	ReasonNameOffsetOutOfBounds = "name_offset_out_of_bounds"
	ReasonMessageTooShort       = "message_too_short"
	ReasonTruncatedQuestion     = "truncated_question"
	ReasonTruncatedRRHeader     = "truncated_rr_header"
	ReasonRDATAOutOfBounds      = "rdata_out_of_bounds"
	ReasonRDataTruncated        = "truncated_rdata"
	ReasonInvalidNameAdvance    = "invalid_name_advance"
	ReasonUnknownIPSecGateway   = "unknown_ipsec_gateway_type"
	ReasonTruncatedLabel        = "truncated_label"
	ReasonTruncatedPointer      = "truncated_pointer"
	ReasonPointerOutOfBounds    = "pointer_offset_out_of_bounds"
	ReasonForwardPointer        = "forward_compression_pointer"
	ReasonCycle                 = "compression_pointer_cycle"
	ReasonTooManyPointers       = "too_many_compression_pointers"
	ReasonReservedLabelType     = "reserved_label_type"
	ReasonNameTooLong           = "name_wire_too_long"
)

// Result is the immutable verdict for one name or pointer check.
type Result struct {
	// Kind is the high-level classification.
	Kind Kind

	// Reason is the stable machine-readable failure reason. It is empty for
	// a valid result.
	Reason string

	// Offset is the name start supplied by the caller.
	Offset int

	// NextOffset is the offset immediately after the encoded name field at
	// Offset. It is zero for a failed check that did not consume a complete
	// name.
	NextOffset int

	// PointerCount is the number of compression pointers followed.
	PointerCount int

	// PointerOffset is the location of the pointer that produced the final
	// rejection, when applicable.
	PointerOffset int

	// Target is the decoded pointer target, when applicable.
	Target int

	// Visited is the number of distinct traversal positions retained.
	Visited int

	detail string
}

// Valid reports whether the checked name is accepted.
func (r Result) Valid() bool { return r.Kind == KindValid }

// Error implements error for rejected results.
func (r Result) Error() string {
	if r.Reason == "" {
		return "dns compression validation rejected"
	}
	if r.detail != "" {
		return fmt.Sprintf("dns compression: %s: %s", r.Reason, r.detail)
	}
	return fmt.Sprintf("dns compression: %s at name offset %d", r.Reason, r.Offset)
}

// IsPointerViolation reports whether the rejection is caused by the
// compression-pointer graph itself rather than generic wire truncation or
// another DNS grammar error.
func (r Result) IsPointerViolation() bool {
	switch r.Reason {
	case ReasonPointerOutOfBounds, ReasonCycle, ReasonForwardPointer,
		ReasonTooManyPointers, ReasonTruncatedPointer:
		return true
	default:
		return false
	}
}

func validResult(offset, nextOffset, pointers, visited int) Result {
	return Result{
		Kind:         KindValid,
		Offset:       offset,
		NextOffset:   nextOffset,
		PointerCount: pointers,
		Visited:      visited,
	}
}

func failure(kind Kind, reason string, offset int) Result {
	return Result{Kind: kind, Reason: reason, Offset: offset}
}

func (r Result) withDetail(format string, args ...any) Result {
	r.detail = fmt.Sprintf(format, args...)
	return r
}
