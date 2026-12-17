package main

import (
	"fmt"
	"log/slog"
	"net/url"
	"strings"
)

func parseLogLevel(s string) (slog.Level, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "debug":
		return slog.LevelDebug, nil
	case "info":
		return slog.LevelInfo, nil
	case "warn", "warning":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	default:
		return 0, fmt.Errorf("invalid --log-level %q (want debug, info, warn, or error)", s)
	}
}

// redactNixRemote removes credentials, query strings and fragments from a
// NIX_REMOTE value before it is logged.
func redactNixRemote(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if !strings.Contains(raw, "://") {
		return raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "<redacted>"
	}
	u.User = nil
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}

func accessLogDestination(path string) string {
	switch path {
	case "":
		return "disabled"
	case "-":
		return "stdout"
	default:
		return path
	}
}
