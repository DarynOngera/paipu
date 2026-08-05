package live

import (
	"bytes"
	"io"
	"strings"
	"testing"
	"time"
)

func TestLineWriterSplitsLines(t *testing.T) {
	var buf bytes.Buffer
	s := newForTest(&buf, "test", false)
	w := s.LineWriter("nmap")
	if _, err := io.WriteString(w, "hello\nworld\rpart\nrest"); err != nil {
		t.Fatal(err)
	}
	// \r resets the line, so the \r-terminated "world" becomes a progress
	// update (ignored in non-TTY mode) and "part" is the flushed line.
	want := "[nmap] hello\n[nmap] part\n"
	if buf.String() != want {
		t.Fatalf("output = %q, want %q", buf.String(), want)
	}
}

func TestStatusAndRows(t *testing.T) {
	var buf bytes.Buffer
	s := newForTest(&buf, "test", false)
	s.AddTool("nmap", "network")
	s.AddTool("nmap", "network") // duplicate ignored
	s.Status("nmap", StateOK, "0:03")

	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.rows) != 1 {
		t.Fatalf("rows = %d, want 1", len(s.rows))
	}
	if s.rows[0].name != "nmap" || s.rows[0].state != StateOK || s.rows[0].detail != "0:03" {
		t.Fatalf("bad row: %+v", s.rows[0])
	}
}

func TestNonTTYStreamsImmediately(t *testing.T) {
	var buf bytes.Buffer
	s := newForTest(&buf, "test", false)
	s.AddTool("nmap", "network")
	s.Status("nmap", StateRunning, "")
	s.Line("network", "starting nmap")
	if !strings.Contains(buf.String(), "[network] starting nmap") {
		t.Fatalf("missing streamed line: %q", buf.String())
	}
}

func TestTTYRenderBoundedAndProgress(t *testing.T) {
	var buf bytes.Buffer
	s := newForTest(&buf, "test", true)
	defer s.Finish()
	s.AddTool("nmap", "network")
	s.Status("nmap", StateRunning, "")
	s.Progress("nmap", "Scanned 50/100 ports")
	s.Line("nmap", "completed something")

	s.mu.Lock()
	content := s.content()
	s.mu.Unlock()

	joined := strings.Join(content, "\n")
	if !strings.Contains(joined, "nmap") || !strings.Contains(joined, StateRunning) {
		t.Fatalf("missing status row: %q", joined)
	}
	if !strings.Contains(joined, "Scanned 50/100 ports") {
		t.Fatalf("missing progress line: %q", joined)
	}
	if len(content) > maxHeight+2 {
		t.Fatalf("content height %d exceeds budget", len(content))
	}
}

func TestTTYFinishClearsRegion(t *testing.T) {
	var buf bytes.Buffer
	s := newForTest(&buf, "test", true)
	s.AddTool("nmap", "network")
	s.Status("nmap", StateOK, "0:02")
	s.render()
	s.mu.Lock()
	drawn := s.drawn
	s.mu.Unlock()
	if drawn == 0 {
		t.Fatal("render drew nothing")
	}
	s.Finish()
	out := buf.String()
	if !strings.Contains(out, "\x1b[J") {
		t.Fatalf("Finish did not clear below the region: %q", out)
	}
	if !strings.Contains(out, "\x1b["+itoa(drawn)+"A") {
		t.Fatalf("Finish did not move up the drawn region: %q", out)
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

func TestFinishIdempotent(t *testing.T) {
	var buf bytes.Buffer
	s := newForTest(&buf, "test", true)
	s.Finish()
	s.Finish() // must not panic or block
}

func TestTrunc(t *testing.T) {
	s := strings.Repeat("x", renderCol+50)
	got := trunc(s)
	if len([]rune(got)) > renderCol {
		t.Fatalf("trunc left %d runes", len([]rune(got)))
	}
	short := "short"
	if trunc(short) != short {
		t.Fatalf("trunc altered short string")
	}
}

func TestElapsedFormat(t *testing.T) {
	s := &Sink{started: time.Now().Add(-2 * time.Minute)}
	if !strings.Contains(elapsed(s.started), "2m0s") {
		t.Fatalf("unexpected elapsed: %q", elapsed(s.started))
	}
}
