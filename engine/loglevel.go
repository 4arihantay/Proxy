package main

import (
	"log"
	"strings"
	"sync/atomic"
)

// The engine honours the config's logLevel instead of accepting it and
// ignoring it. Levels: "error" (only failures), "info" (default: lifecycle and
// warnings), "debug" (per-connection detail). Output always carries the same
// [error]/[info]/[debug] tag so log scrapers keep working.
const (
	logLevelError = 1
	logLevelInfo  = 2
	logLevelDebug = 3
)

var currentLogLevel atomic.Int32

func init() {
	currentLogLevel.Store(logLevelInfo)
}

func setLogLevel(value string) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "error", "err", "warn", "warning":
		currentLogLevel.Store(logLevelError)
	case "", "info":
		currentLogLevel.Store(logLevelInfo)
	case "debug", "trace":
		currentLogLevel.Store(logLevelDebug)
	default:
		currentLogLevel.Store(logLevelInfo)
	}
}

func logLevelAllows(level int32) bool {
	return level <= currentLogLevel.Load()
}

func logErrorf(format string, v ...interface{}) {
	if logLevelAllows(logLevelError) {
		log.Printf("[error] "+format, v...)
	}
}

func logInfof(format string, v ...interface{}) {
	if logLevelAllows(logLevelInfo) {
		log.Printf("[info] "+format, v...)
	}
}

func logDebugf(format string, v ...interface{}) {
	if logLevelAllows(logLevelDebug) {
		log.Printf("[debug] "+format, v...)
	}
}
