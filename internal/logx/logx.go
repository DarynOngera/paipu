package logx

import (
	"fmt"
	"io"
	"os"
	"sync"
	"time"
)

type Level int

const (
	LevelDebug Level = iota
	LevelInfo
	LevelWarn
	LevelErr
)

func (l Level) String() string {
	switch l {
	case LevelDebug:
		return "DEBUG"
	case LevelInfo:
		return "INFO"
	case LevelWarn:
		return "WARNING"
	case LevelErr:
		return "ERROR"
	}
	return "UNKNOWN"
}

type Logger struct {
	mu    sync.Mutex
	out   io.Writer
	level Level
}

func New(w io.Writer, l Level) *Logger {
	if w == nil {
		w = os.Stderr
	}
	return &Logger{out: w, level: l}
}

var Default = New(nil, LevelInfo)

func SetLevel(l Level) { Default.SetLevel(l) }

// Package-level helpers delegate to Default.

func Debug(stage, msg string) { Default.Debug(stage, msg) }
func Info(stage, msg string)  { Default.Info(stage, msg) }
func Warn(stage, msg string)  { Default.Warn(stage, msg) }
func Error(stage, msg string) { Default.Error(stage, msg) }

func Debugf(stage, format string, a ...interface{}) { Default.Debugf(stage, format, a...) }
func Infof(stage, format string, a ...interface{})  { Default.Infof(stage, format, a...) }
func Warnf(stage, format string, a ...interface{})  { Default.Warnf(stage, format, a...) }
func Errorf(stage, format string, a ...interface{}) { Default.Errorf(stage, format, a...) }

func (l *Logger) SetLevel(v Level) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.level = v
}

func (l *Logger) enabled(v Level) bool {
	return v >= l.level
}

func (l *Logger) log(v Level, stage, msg string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.enabled(v) {
		return
	}
	ts := time.Now().Format("2006-01-02 15:04:05")
	line := ts + " " + pad(v.String())
	if stage != "" {
		line += " [" + stage + "]"
	}
	fmt.Fprintf(l.out, "%s %s\n", line, msg)
}

func pad(s string) string {
	for len(s) < 7 {
		s += " "
	}
	return s
}

func (l *Logger) Debug(stage, msg string) { l.log(LevelDebug, stage, msg) }
func (l *Logger) Info(stage, msg string)  { l.log(LevelInfo, stage, msg) }
func (l *Logger) Warn(stage, msg string)  { l.log(LevelWarn, stage, msg) }
func (l *Logger) Error(stage, msg string) { l.log(LevelErr, stage, msg) }

func (l *Logger) Debugf(stage, format string, a ...interface{}) {
	l.log(LevelDebug, stage, sprintf(format, a...))
}
func (l *Logger) Infof(stage, format string, a ...interface{}) {
	l.log(LevelInfo, stage, sprintf(format, a...))
}
func (l *Logger) Warnf(stage, format string, a ...interface{}) {
	l.log(LevelWarn, stage, sprintf(format, a...))
}
func (l *Logger) Errorf(stage, format string, a ...interface{}) {
	l.log(LevelErr, stage, sprintf(format, a...))
}

func sprintf(format string, a ...interface{}) string {
	return fmt.Sprintf(format, a...)
}
