// Package adapter implements one adapter per security tool. Each adapter owns
// its argument construction and output parsing; there is no generic tool API.
package adapter

import (
	"context"
	"errors"

	"securitypipeline/internal/runner"
)

// ErrToolUnavailable is returned when a tool's binary is missing locally.
var ErrToolUnavailable = errors.New("tool unavailable")

// ErrToolTimedOut is returned when a tool exceeded its execution budget.
var ErrToolTimedOut = errors.New("tool timed out")

// Runner executes argv arrays. runner.Run is the production implementation;
// tests may substitute a fake to keep pipeline tests hermetic.
type Runner interface {
	Run(ctx context.Context, opts runner.Options, argv ...string) runner.Result
}
