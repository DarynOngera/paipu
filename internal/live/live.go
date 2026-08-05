// Package live provides an optional real-time view of an assessment: a small
// ANSI dashboard (status rows per tool plus a streaming output pane) when
// stderr is a terminal, or plain [tool]-prefixed line streaming otherwise. It
// is stdlib-only and never alters the evidence capture performed by the
// runner; it only mirrors output as it streams.
package live

import (
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	// maxLine caps a single buffered tool line so runaway output cannot grow
	// memory without bound.
	maxLine = 1024
	// renderCol truncates rendered lines so a row stays on one terminal line
	// (prevents cursor-math corruption from line wrapping).
	renderCol = 120
	// maxRows caps the visible status rows; overflow collapses to a marker so
	// the dashboard stays within a typical terminal height.
	maxRows = 14
	// maxHeight is the assumed terminal height used to size the dashboard
	// (no external term-size dependency available in stdlib).
	maxHeight = 24
	// minPaneLines keeps the output pane usable even with many rows.
	minPaneLines = 4
	// scrollMax bounds the retained scrollback in the pane.
	scrollMax = 400
)

// statuses rendered in the dashboard.
const (
	StateQueued      = "queued"
	StateRunning     = "running"
	StateOK          = "ok"
	StateFailed      = "failed"
	StateTimedOut    = "timedout"
	StateUnavailable = "unavailable"
	StateSkipped     = "skipped"
)

var ansiRe = regexp.MustCompile(`\x1b\[[0-9;?]*[A-Za-z]|\x1b\][^\x07]*\x07`)

type row struct {
	name   string
	stage  string
	state  string
	detail string
}

type line struct {
	label string
	text  string
}

// Sink is the live view. Zero value is not usable; construct with New.
type Sink struct {
	mu       sync.Mutex
	out      io.Writer
	isTTY    bool
	color    bool
	header   string
	rows     []*row
	byTool   map[string]*row
	scroll   []line
	progress map[string]string
	started  time.Time
	drawn    int
	stopCh   chan struct{}
	doneCh   chan struct{}
	closed   bool
}

// New creates a live sink writing to out (typically os.Stderr). When out is a
// terminal a dashboard is rendered; otherwise output streams as prefixed
// lines. NO_COLOR disables ANSI colors.
func New(out io.Writer, header string) *Sink {
	return newForTest(out, header, isCharDevice(out))
}

// newForTest constructs a sink with an explicit TTY flag so tests can exercise
// both rendering modes hermetically.
func newForTest(out io.Writer, header string, tty bool) *Sink {
	s := &Sink{
		out:      out,
		isTTY:    tty,
		color:    tty && os.Getenv("NO_COLOR") == "",
		header:   header,
		byTool:   map[string]*row{},
		progress: map[string]string{},
		started:  time.Now(),
		stopCh:   make(chan struct{}),
		doneCh:   make(chan struct{}),
	}
	if s.out == nil {
		s.out = io.Discard
	}
	if tty {
		go s.renderLoop()
	}
	return s
}

func isCharDevice(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}

// AddTool registers a planned tool as a dashboard row in queued state.
func (s *Sink) AddTool(name, stage string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.byTool[name]; ok {
		return
	}
	r := &row{name: name, stage: stage, state: StateQueued}
	s.rows = append(s.rows, r)
	s.byTool[name] = r
}

// Status updates a tool row's state and optional detail (duration/error).
func (s *Sink) Status(name, state, detail string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r, ok := s.byTool[name]; ok {
		r.state = state
		r.detail = detail
	}
}

// State returns a tool row's current state, or "" when the tool was never
// registered.
func (s *Sink) State(name string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r, ok := s.byTool[name]; ok {
		return r.state
	}
	return ""
}

// Line appends a completed output line to the pane. label prefixes the line
// (the tool name or a system stage like "network").
func (s *Sink) Line(label, text string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.isTTY {
		fmt.Fprintf(s.out, "[%s] %s\n", label, text)
		return
	}
	s.scroll = append(s.scroll, line{label: label, text: text})
	if len(s.scroll) > scrollMax {
		s.scroll = s.scroll[len(s.scroll)-scrollMax:]
	}
}

// Progress sets the in-place progress line for a tool (from \r updates).
// Progress lines are ignored when not rendering a dashboard.
func (s *Sink) Progress(tool, text string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.isTTY {
		return
	}
	if text == "" {
		delete(s.progress, tool)
		return
	}
	s.progress[tool] = text
}

// LineWriter returns a per-tool writer that splits output into lines on '\n'
// and treats '\r' as an in-place progress update.
func (s *Sink) LineWriter(tool string) io.Writer {
	return &lineWriter{s: s, tool: tool}
}

type lineWriter struct {
	s    *Sink
	tool string
	buf  []byte
}

func (w *lineWriter) Write(p []byte) (int, error) {
	for _, b := range p {
		switch b {
		case '\n':
			w.s.Line(w.tool, string(w.buf))
			w.buf = w.buf[:0]
		case '\r':
			w.s.Progress(w.tool, string(w.buf))
			w.buf = w.buf[:0]
		default:
			if len(w.buf) < maxLine {
				w.buf = append(w.buf, b)
			}
		}
	}
	return len(p), nil
}

// Finish stops the render loop and clears the dashboard region so normal
// output can follow. It is safe to call more than once.
func (s *Sink) Finish() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	s.mu.Unlock()
	if s.isTTY {
		close(s.stopCh)
		<-s.doneCh
	}
	s.clearRegion()
}

func (s *Sink) renderLoop() {
	t := time.NewTicker(100 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-s.stopCh:
			close(s.doneCh)
			return
		case <-t.C:
			s.render()
		}
	}
}

// render redraws the dashboard in place. It leaves the cursor just below the
// drawn region so each redraw starts by moving up to its top.
func (s *Sink) render() {
	s.mu.Lock()
	content := s.content()
	drawn := s.drawn
	s.mu.Unlock()

	var b strings.Builder
	if drawn > 0 {
		fmt.Fprintf(&b, "\x1b[%dA", drawn)
	}
	b.WriteString("\r")
	for i, rowLine := range content {
		b.WriteString("\x1b[K")
		if i == len(content)-1 {
			b.WriteString(rowLine)
			b.WriteString("\r")
		} else {
			b.WriteString(rowLine)
			b.WriteString("\r\n")
		}
	}
	for i := len(content); i < drawn; i++ {
		b.WriteString("\x1b[K\r\n")
	}
	io.WriteString(s.out, b.String())

	s.mu.Lock()
	s.drawn = len(content)
	s.mu.Unlock()
}

func (s *Sink) clearRegion() {
	s.mu.Lock()
	drawn := s.drawn
	s.mu.Unlock()
	if !s.isTTY || drawn == 0 {
		return
	}
	var b strings.Builder
	fmt.Fprintf(&b, "\x1b[%dA", drawn)
	b.WriteString("\r")
	for i := 0; i < drawn; i++ {
		b.WriteString("\x1b[K")
		if i < drawn-1 {
			b.WriteString("\r\n")
		}
	}
	b.WriteString("\x1b[J")
	io.WriteString(s.out, b.String())
}

// content builds the dashboard lines under the caller's lock. The total
// height is bounded to maxHeight (header + status rows + separator + pane).
func (s *Sink) content() []string {
	out := make([]string, 0, maxRows+maxHeight)
	out = append(out, trunc(s.headerColor()+elapsed(s.started)))

	rows := s.rows
	extra := 0
	if len(rows) > maxRows {
		extra = 1
		rows = rows[:maxRows]
	}
	for _, r := range rows {
		out = append(out, trunc(s.statusColor(r)))
	}
	if extra > 0 {
		out = append(out, fmt.Sprintf("… %d more tools (queued)", len(s.rows)-maxRows))
	}

	out = append(out, strings.Repeat("─", 24)+" output ")
	out = append(out, s.paneLines(paneBudget(len(rows), extra))...)
	return out
}

// paneBudget computes how many output lines fit under the header, status rows
// and separator within maxHeight.
func paneBudget(rows, extra int) int {
	h := maxHeight - 1 - rows - extra - 1
	if h < minPaneLines {
		h = minPaneLines
	}
	if h > scrollMax {
		h = scrollMax
	}
	return h
}

// paneLines returns the output lines for the pane: the tail of the scrollback
// plus each running tool's in-place progress line.
func (s *Sink) paneLines(budget int) []string {
	var prog []string
	for tool, text := range s.progress {
		prog = append(prog, fmt.Sprintf("[%s] %s", tool, text))
	}
	scrollN := budget - len(prog)
	if scrollN < 0 {
		scrollN = 0
	}
	if len(prog) > budget {
		prog = prog[:budget]
	}
	start := 0
	if len(s.scroll) > scrollN {
		start = len(s.scroll) - scrollN
	}
	pane := make([]string, 0, budget)
	for _, l := range s.scroll[start:] {
		pane = append(pane, fmt.Sprintf("[%s] %s", l.label, l.text))
	}
	return append(pane, prog...)
}

func (s *Sink) statusColor(r *row) string {
	line := fmt.Sprintf("%-14s %-12s %-9s %s", r.name, r.stage, r.state, r.detail)
	if !s.color {
		return line
	}
	c := map[string]string{
		StateQueued:      "\x1b[90m", // gray
		StateRunning:     "\x1b[36m", // cyan
		StateOK:          "\x1b[32m", // green
		StateFailed:      "\x1b[31m", // red
		StateTimedOut:    "\x1b[31m",
		StateUnavailable: "\x1b[33m", // yellow
		StateSkipped:     "\x1b[33m",
	}
	code, ok := c[r.state]
	if !ok {
		return line
	}
	return fmt.Sprintf("%s%-14s\x1b[0m %-12s %s%s %s", code, r.name, r.stage, code, r.state, r.detail)
}

func (s *Sink) headerColor() string {
	if !s.color {
		return "security-pipeline " + s.header
	}
	return "\x1b[1msecurity-pipeline " + s.header + "\x1b[0m"
}

func elapsed(start time.Time) string {
	d := time.Since(start).Round(time.Second)
	return fmt.Sprintf("  elapsed %s", d)
}

func trunc(s string) string {
	rs := []rune(s)
	if len(rs) <= renderCol {
		return s
	}
	return string(rs[:renderCol-1]) + "…"
}

// StripANSI removes escape sequences from text (used when testing parsing).
func StripANSI(s string) string { return ansiRe.ReplaceAllString(s, "") }
