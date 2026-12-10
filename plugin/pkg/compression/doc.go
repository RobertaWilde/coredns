// Package compression provides bounded validation for DNS name compression
// pointers in untrusted wire responses.
//
// The validator is safe for concurrent use and performs no unbounded
// allocation. Its CheckName method walks the same wire grammar as a DNS name
// decoder, but never indexes the packet without a bounds check and never
// follows an unbounded pointer chain.
package compression
