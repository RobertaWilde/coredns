//go:build race

package caaauth

// raceDetectorEnabled reports whether the test binary was built with the race
// detector. The timing gate is a production-performance measurement and is
// skipped under -race because instrumentation inflates per-check cost.
const raceDetectorEnabled = true
