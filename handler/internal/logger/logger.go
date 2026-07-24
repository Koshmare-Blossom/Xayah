// Package logger provides structured logging for the Xayah handler.
//
// Rules:
//   - No secrets, keys or session identifiers are logged in plaintext.
//   - Each message carries the level (INFO, WARN, ERROR, DEBUG) and a UTC timestamp.
//   - The effective level is configurable at initialisation.
package logger

import (
	"fmt"
	"io"
	"os"
	"sync"
	"time"
)

// Level represents a log severity level.
type Level int

const (
	LevelDebug Level = iota
	LevelInfo
	LevelWarn
	LevelError
	LevelNone
)

var levelLabel = map[Level]string{
	LevelDebug: "DEBUG",
	LevelInfo:  "INFO ",
	LevelWarn:  "WARN ",
	LevelError: "ERROR",
}

// Logger is a logging instance.
type Logger struct {
	mu    sync.Mutex
	out   io.Writer
	level Level
}

var std = &Logger{out: os.Stderr, level: LevelInfo}

// SetLevel sets the effective level of the default logger.
func SetLevel(l Level) {
	std.mu.Lock()
	defer std.mu.Unlock()
	std.level = l
}

// SetOutput redirects the output of the default logger.
func SetOutput(w io.Writer) {
	std.mu.Lock()
	defer std.mu.Unlock()
	std.out = w
}

func (l *Logger) emit(level Level, msg string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if level < l.level {
		return
	}
	label, ok := levelLabel[level]
	if !ok {
		label = "?????"
	}
	ts := time.Now().UTC().Format("2006-01-02T15:04:05Z")
	_, _ = fmt.Fprintf(l.out, "[%s][%s] %s\n", ts, label, msg)
}

// Debug emits a DEBUG level message.
func Debug(format string, args ...any) {
	std.emit(LevelDebug, fmt.Sprintf(format, args...))
}

// Info emits an INFO level message.
func Info(format string, args ...any) {
	std.emit(LevelInfo, fmt.Sprintf(format, args...))
}

// Warn emits a WARN level message.
func Warn(format string, args ...any) {
	std.emit(LevelWarn, fmt.Sprintf(format, args...))
}

// Error emits an ERROR level message.
func Error(format string, args ...any) {
	std.emit(LevelError, fmt.Sprintf(format, args...))
}
