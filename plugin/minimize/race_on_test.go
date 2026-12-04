//go:build race

package minimize

// raceDetectorEnabled reports whether the test binary was built with the
// race detector. The timing gate in TestPerformanceBudget100k is a
// production-performance measurement and is skipped under -race because
// instrumentation inflates per-query cost several fold.
const raceDetectorEnabled = true
