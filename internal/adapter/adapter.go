// Package adapter implements one adapter per security tool. Every adapter
// implements the tool.ToolRunner interface (Run(ctx, runner.Command,
// tool.Request)) and contributes its tool.Definition to the catalog in
// catalog.go, so planning and execution stay fully driven by the tool package.
package adapter

import (
	"errors"

	"securitypipeline/internal/runner"
)

// ErrToolUnavailable is returned when a tool's binary is missing locally.
var ErrToolUnavailable = errors.New("tool unavailable")

// ErrToolTimedOut is returned when a tool exceeded its execution budget.
var ErrToolTimedOut = errors.New("tool timed out")

// ErrWordlistUnavailable is returned when a tool needs a wordlist file that is
// not present on the local machine.
var ErrWordlistUnavailable = errors.New("no wordlist available")

// Runner is the command-execution interface passed to adapters; it is an
// alias of runner.Command.
type Runner = runner.Command
