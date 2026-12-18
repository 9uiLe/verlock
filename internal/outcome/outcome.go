// Package outcome is the closed set of process terminations a runner can
// observe. Callers match on a TerminationHandler so a new termination
// fails the build at every consumer.
package outcome

import (
	"fmt"

	"github.com/9uiLe/verlock/internal/reason"
)

const (
	// NameNormal is the predicate spelling of Exited.
	NameNormal = "normal"
	// NameTimeout is the predicate spelling of TimedOut.
	NameTimeout = "timeout"
	// NameSignal is the predicate spelling of Signaled.
	NameSignal = "signal"
	// NameStartFailure is the predicate spelling of StartFailed.
	NameStartFailure = "start-failure"
)

// Termination is a closed sum. Other packages cannot implement it.
type Termination interface {
	isTermination()
	seal(terminationMatch)
}

// Exited means the process terminated with a status in 0..255.
type Exited struct{ Code int }

// TimedOut means the policy timeout fired.
type TimedOut struct{}

// Signaled means the process died from a signal in 1..127.
type Signaled struct{ Signal int }

// StartFailed means the process never started, or its output could not be captured.
type StartFailed struct{ Detail string }

func (Exited) isTermination()      {}
func (TimedOut) isTermination()    {}
func (Signaled) isTermination()    {}
func (StartFailed) isTermination() {}

type terminationMatch interface {
	exited(Exited)
	timedOut(TimedOut)
	signaled(Signaled)
	startFailed(StartFailed)
}

func (v Exited) seal(m terminationMatch)      { m.exited(v) }
func (v TimedOut) seal(m terminationMatch)    { m.timedOut(v) }
func (v Signaled) seal(m terminationMatch)    { m.signaled(v) }
func (v StartFailed) seal(m terminationMatch) { m.startFailed(v) }

// TerminationHandler receives exactly one termination case.
type TerminationHandler[T any] interface {
	Exited(Exited) T
	TimedOut(TimedOut) T
	Signaled(Signaled) T
	StartFailed(StartFailed) T
}

// MatchTermination dispatches v to the matching handler method.
// A nil termination is reported as StartFailed so a missing observation
// cannot be mistaken for a successful exit.
func MatchTermination[T any](v Termination, h TerminationHandler[T]) T {
	if v == nil || h == nil {
		var zero StartFailed
		if h == nil {
			var out T
			return out
		}
		return h.StartFailed(zero)
	}
	box := &termBox[T]{h: h}
	v.seal(box)
	return box.out
}

type termBox[T any] struct {
	h   TerminationHandler[T]
	out T
}

func (b *termBox[T]) exited(v Exited)           { b.out = b.h.Exited(v) }
func (b *termBox[T]) timedOut(v TimedOut)       { b.out = b.h.TimedOut(v) }
func (b *termBox[T]) signaled(v Signaled)       { b.out = b.h.Signaled(v) }
func (b *termBox[T]) startFailed(v StartFailed) { b.out = b.h.StartFailed(v) }

type encoded struct {
	name string
	code int
}

type encodeHandler struct{}

func (encodeHandler) Exited(v Exited) encoded {
	return encoded{name: NameNormal, code: v.Code}
}
func (encodeHandler) TimedOut(TimedOut) encoded {
	return encoded{name: NameTimeout, code: -1}
}
func (encodeHandler) Signaled(v Signaled) encoded {
	return encoded{name: NameSignal, code: v.Signal}
}
func (encodeHandler) StartFailed(StartFailed) encoded {
	return encoded{name: NameStartFailure, code: -1}
}

// Encode writes the predicate spelling of a termination.
func Encode(v Termination) (name string, code int, err error) {
	if v == nil {
		return "", 0, reason.E(reason.MetadataInvalid, "missing termination")
	}
	out := MatchTermination(v, encodeHandler{})
	if !validPair(out.name, out.code) {
		return "", 0, reason.E(reason.MetadataInvalid, "termination and exit code are invalid")
	}
	return out.name, out.code, nil
}

// Decode parses a predicate termination into the closed sum.
// Invalid combinations are rejected instead of collapsed into a boolean.
func Decode(name string, code int) (Termination, error) {
	switch name {
	case NameNormal:
		if code < 0 || code > 255 {
			return nil, reason.E(reason.MetadataInvalid, "normal exit code must be 0..255")
		}
		return Exited{Code: code}, nil
	case NameTimeout:
		if code != -1 {
			return nil, reason.E(reason.MetadataInvalid, "timeout exit code must be -1")
		}
		return TimedOut{}, nil
	case NameSignal:
		if code < 1 || code > 127 {
			return nil, reason.E(reason.MetadataInvalid, "signal number must be 1..127")
		}
		return Signaled{Signal: code}, nil
	case NameStartFailure:
		if code != -1 {
			return nil, reason.E(reason.MetadataInvalid, "start-failure exit code must be -1")
		}
		return StartFailed{}, nil
	default:
		return nil, reason.Ef(reason.MetadataInvalid, "unknown termination %q", name)
	}
}

func validPair(name string, code int) bool {
	_, err := Decode(name, code)
	return err == nil
}

// Detail is a short description for logs. It is not a verdict.
func Detail(v Termination) string {
	return MatchTermination(v, detailHandler{})
}

type detailHandler struct{}

func (detailHandler) Exited(v Exited) string {
	return fmt.Sprintf("exited %d", v.Code)
}
func (detailHandler) TimedOut(TimedOut) string { return "timed out" }
func (detailHandler) Signaled(v Signaled) string {
	return fmt.Sprintf("signal %d", v.Signal)
}
func (detailHandler) StartFailed(v StartFailed) string {
	if v.Detail == "" {
		return "start failed"
	}
	return "start failed: " + v.Detail
}
