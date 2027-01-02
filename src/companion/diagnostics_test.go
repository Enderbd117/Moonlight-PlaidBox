// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type logTransport func(*http.Request) (int, string)

func (f logTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	code, body := f(r)
	h := make(http.Header)
	if code == 302 {
		h.Set("Location", "https://example.invalid/other")
	}
	return &http.Response{StatusCode: code, Header: h, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
}

const privateMeta = `{"id":123,"full_name":"example/test","private":true,"visibility":"private"}`

func logCommand() command {
	return command{Op: "log-enable", Repository: "example/test", Token: "github_pat_" + strings.Repeat("x", 45)}
}
func TestLogOptInAndClear(t *testing.T) {
	ctx := context.Background()
	d := newDiagnostics(t.TempDir())
	if d.begin() {
		t.Fatal("default enabled")
	}
	d.end(nil, time.Now())
	d.flush(ctx)
	if files, _ := os.ReadDir(d.dir); len(files) != 0 {
		t.Fatal("off wrote data")
	}
	d.client.Transport = logTransport(func(r *http.Request) (int, string) { return 200, privateMeta })
	s := &server{logs: d, data: storage(d.dir), stopping: ctx, visible: foregroundTest}
	h := httptest.NewServer(http.HandlerFunc(s.handle))
	defer h.Close()
	ws := dialUI(t, h)
	defer ws.Close()
	expectReady(t, ws)
	q := logCommand()
	if err := ws.WriteJSON(q); err != nil {
		t.Fatal(err)
	}
	event := assertType(t, ws, "log-status")
	buf, _ := json.Marshal(event)
	if event["repository"] != q.Repository || bytes.Contains(buf, []byte(q.Token)) {
		t.Fatal("bad status")
	}
	info, err := os.Stat(filepath.Join(d.dir, logConfig))
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("config mode")
	}
	if !newDiagnostics(d.dir).begin() {
		t.Fatal("opt-in lost")
	}
	d.end(&streamLog{}, time.Now())
	if err := ws.WriteJSON(command{Op: "log-disable"}); err != nil {
		t.Fatal(err)
	}
	if got := assertType(t, ws, "log-status"); got["state"] != "off" || d.begin() {
		t.Fatal("disable")
	}
	if files, _ := os.ReadDir(d.dir); len(files) != 0 {
		t.Fatal("leftover data")
	}
}
func TestLogUploadAndRetry(t *testing.T) {
	ctx := context.Background()
	d := newDiagnostics(t.TempDir())
	q := logCommand()
	writes := 0
	path := ""
	d.client.Transport = logTransport(func(r *http.Request) (int, string) {
		if r.URL.Scheme != "https" || r.Host != "api.github.com" || r.Header.Get("Authorization") != "Bearer "+q.Token {
			t.Fatal("request origin")
		}
		if r.Method == "GET" {
			return 200, privateMeta
		}
		writes++
		if r.Method != "PUT" || !strings.HasPrefix(r.URL.Path, "/repos/example/test/contents/sessions/") || !strings.HasSuffix(r.URL.Path, ".json.gz") {
			t.Fatal("bad path")
		}
		if writes == 1 {
			path = r.URL.Path
			return 503, ""
		}
		if r.URL.Path != path {
			t.Fatal("retry changed destination")
		}
		var payload struct{ Content string }
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatal(err)
		}
		b, err := base64.StdEncoding.DecodeString(payload.Content)
		if err != nil {
			t.Fatal(err)
		}
		z, err := gzip.NewReader(bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(z)
		if err != nil {
			t.Fatal(err)
		}
		var report streamLog
		if json.Unmarshal(raw, &report) != nil || len(report.Samples) != 1 || report.Samples[0]["queueUs"] != 345 || report.Samples[0]["audioMinusVideoUs"] != -123 {
			t.Fatal("sample mismatch")
		}
		for _, secret := range []string{q.Token, q.Repository, "192.0.2.123", "secret game", "bad-field"} {
			if bytes.Contains(raw, []byte(secret)) {
				t.Fatal("unexpected metadata")
			}
		}
		return 201, "{}"
	})
	if d.configure(ctx, q)["state"] != "ready" || !d.begin() {
		t.Fatal("enable")
	}
	now := time.Now()
	c := newCapture(command{Address: "192.0.2.123", Codec: "secret game", Token: q.Token}, now)
	for _, s := range []string{`{"bad-field":4}`, `{"queueUs":"secret game"}`, `{"queueUs":-1}`, `{"queueUs":345,"audioMinusVideoUs":-123}`, `{"queueUs":400}`} {
		c.record([]byte(s), now.Add(time.Second))
	}
	report := c.finish(now.Add(2*time.Second), "client_closed")
	d.end(&report, now)
	d.flush(ctx)
	if d.status()["pending"] != 1 || writes != 1 {
		t.Fatal("failed write discarded")
	}
	restored := newDiagnostics(d.dir)
	restored.client = d.client
	restored.begin()
	restored.flush(ctx)
	if writes != 1 {
		t.Fatal("upload during stream")
	}
	restored.end(nil, time.Now())
	restored.flush(ctx)
	if restored.status()["pending"] != 0 || writes != 2 || restored.state != "sent" {
		t.Fatal("retry failed")
	}
}
func TestLogDestinationChecks(t *testing.T) {
	d := newDiagnostics(t.TempDir())
	ctx := context.Background()
	q := logCommand()
	calls := 0
	d.client.Transport = logTransport(func(r *http.Request) (int, string) { calls++; return 200, privateMeta })
	bad := q
	bad.Repository = "example/test/../../../other"
	if d.configure(ctx, bad)["state"] != "invalid" || calls != 0 {
		t.Fatal("invalid repo")
	}
	if d.configure(ctx, q)["state"] != "ready" {
		t.Fatal("setup")
	}
	d.end(&streamLog{}, time.Now())
	for _, meta := range []string{strings.Replace(privateMeta, "true", "false", 1), strings.Replace(privateMeta, "123", "456", 1), strings.Replace(privateMeta, "example", "another", 1), "redirect"} {
		d.client.Transport = logTransport(func(r *http.Request) (int, string) {
			if r.Method != "GET" || r.Host != "api.github.com" {
				t.Fatal("sent to changed destination")
			}
			if meta == "redirect" {
				return 302, ""
			}
			return 200, meta
		})
		d.flush(ctx)
		if d.status()["pending"] != 1 || d.state != "private" {
			t.Fatal("did not fail closed")
		}
	}
}
func TestLogBounds(t *testing.T) {
	now := time.Now()
	c := newCapture(command{}, now)
	for i := 0; i < maxSamples+2; i++ {
		c.record([]byte(`{"rx":1}`), now.Add(time.Duration(i)*time.Second))
	}
	r := c.finish(now.Add(2*time.Hour), "ended")
	if r.Omitted != 2 || len(r.Samples) != maxSamples || r.Samples[0]["atMs"] != 2000 {
		t.Fatal("window")
	}
	d := newDiagnostics(t.TempDir())
	d.dest = destination{ID: 123}
	for i := 0; i < maxPending+1; i++ {
		d.end(&streamLog{}, now.Add(time.Duration(i)*time.Second))
	}
	if len(d.files()) != maxPending {
		t.Fatal("queue cap")
	}
	past := now.Add(-73 * time.Hour)
	for _, name := range d.files() {
		if os.Chtimes(filepath.Join(d.dir, name), past, past) != nil {
			t.Fatal("times")
		}
	}
	if len(d.files()) != 0 {
		t.Fatal("expired")
	}
}

func TestLogAmbiguousCommitRequiresExactBytes(t *testing.T) {
	d := newDiagnostics(t.TempDir())
	dest := destination{ID: 123, Repository: "example/test"}
	var stored string
	d.client.Transport = logTransport(func(r *http.Request) (int, string) {
		if r.Method == "PUT" {
			return 422, "{}"
		}
		if strings.Contains(r.URL.Path, "/contents/") {
			if r.Header.Get("Accept") != "application/vnd.github.raw+json" {
				t.Fatal("not raw content")
			}
			return 200, stored
		}
		return 200, privateMeta
	})
	for _, stored = range []string{"abcd", "1234"} {
		got := d.upload(context.Background(), dest, "20270101-sample.json.gz", []byte("1234"))
		if (got == "sent") != (stored == "1234") {
			t.Fatal("bad retry acknowledgement")
		}
	}
}

func TestLogAutoUploadAfterEnd(t *testing.T) {
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	d := newDiagnostics(t.TempDir())
	uploaded := make(chan bool, 1)
	d.client.Transport = logTransport(func(r *http.Request) (int, string) {
		if r.Method == "PUT" {
			uploaded <- true
			return 201, "{}"
		}
		return 200, privateMeta
	})
	done := make(chan struct{})
	go func() { defer close(done); d.run(ctx) }()
	defer func() { stop(); <-done }()
	if d.configure(ctx, logCommand())["state"] != "ready" || !d.begin() {
		t.Fatal("setup")
	}
	d.end(&streamLog{End: "client_closed"}, time.Now())
	select {
	case <-uploaded:
	case <-time.After(2 * time.Second):
		t.Fatal("upload never started")
	}
}
