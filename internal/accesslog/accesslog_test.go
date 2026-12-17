package accesslog

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestWrapLogsRequest(t *testing.T) {
	var buf bytes.Buffer
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte("hello"))
	})
	handler := New(&buf).Wrap(next)

	req := httptest.NewRequest(http.MethodGet, "/foo", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusCreated || rec.Body.String() != "hello" {
		t.Fatalf("response = %d %q", rec.Code, rec.Body.String())
	}
	line := buf.String()
	if !strings.Contains(line, `"GET /foo HTTP/1.1"`) || !strings.Contains(line, " 201 5 ") {
		t.Fatalf("unexpected access log line: %q", line)
	}
}

func TestRequestLogger(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, nil))
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("nope"))
	})
	handler := RequestLogger(logger)(next)

	req := httptest.NewRequest(http.MethodGet, "/foo?token=secret", nil)
	req.RemoteAddr = "192.0.2.1:1234"
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	var entry map[string]any
	if err := json.Unmarshal(buf.Bytes(), &entry); err != nil {
		t.Fatalf("invalid log JSON %q: %v", buf.String(), err)
	}
	if entry["msg"] != "request" {
		t.Fatalf("msg = %v", entry["msg"])
	}
	if entry["method"] != "GET" || entry["path"] != "/foo" || entry["status"] != float64(http.StatusNotFound) || entry["bytes"] != float64(4) {
		t.Fatalf("unexpected fields: %v", entry)
	}
	if entry["remote_addr"] != "192.0.2.1:1234" {
		t.Fatalf("remote_addr = %v", entry["remote_addr"])
	}
	if _, ok := entry["duration"]; !ok {
		t.Fatal("missing duration field")
	}
	if strings.Contains(buf.String(), "secret") || strings.Contains(buf.String(), "?") {
		t.Fatalf("query string leaked into request log: %s", buf.String())
	}
}
