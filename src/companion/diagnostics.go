// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// One stream at a time. Never serialize command, host, protocol packets or error text.
const maxSamples = 3600
const maxLogSize = 1024 * 1024
const logConfig = "diagnostics.json"
const maxPending = 8

var metricNames = func() map[string]bool {
	fields := make(map[string]bool)
	for _, name := range strings.Fields(`pending peak audioPendingMs assemblyUs queueUs decodeUs renderWaitUs submitUs
 finishUs swapUs outputUs baseUs queuedUs audioMinusVideoUs rttMs jitterMs hostUs loss fec fecFailed
 packets rx shown skipped fps100 rxFps100 kbps videoPath hwFrames submitP95Us webDecodeUs uiQueueUs
 evMeanUs evPeakUs padMeanUs audioTargetFrames audioGaps missingFrames trimmedFrames audioRoute`) {
		fields[name] = true
	}
	return fields
}()

type streamLog struct {
	Version                  string
	StartedUTC               string
	Width, Height, FPS, Kbps int
	Codec                    string
	DurationMs               int64
	End                      string
	Omitted                  int
	Samples                  []map[string]int64
}

type capture struct {
	mu     sync.Mutex
	start  time.Time
	last   time.Time
	report streamLog
	closed bool
}

func newCapture(q command, now time.Time) *capture {
	codec := q.Codec
	if codec != "h264" && codec != "hevc" && codec != "av1" {
		codec = "unknown"
	}
	return &capture{start: now, report: streamLog{Version: version, StartedUTC: now.UTC().Format(time.RFC3339),
		Width: q.Width, Height: q.Height, FPS: q.FPS, Kbps: q.Kbps, Codec: codec}}
}

func (c *capture) record(raw json.RawMessage, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || now.Sub(c.last) < 500*time.Millisecond {
		return
	}
	var sample map[string]int64
	if bytes.Contains(raw, []byte("null")) || json.Unmarshal(raw, &sample) != nil || len(sample) == 0 {
		return
	}
	for k, v := range sample {
		if !metricNames[k] || v > 4294967295 || v < 0 && (k != "audioMinusVideoUs" || v < -60000000) {
			return
		}
	}
	sample["atMs"] = now.Sub(c.start).Milliseconds()
	c.last = now
	r := &c.report
	if len(r.Samples) < maxSamples {
		r.Samples = append(r.Samples, sample)
	} else {
		r.Samples[r.Omitted%maxSamples] = sample
		r.Omitted++
	}
}

func (c *capture) finish(now time.Time, reason string) streamLog {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	r := c.report
	r.DurationMs = now.Sub(c.start).Milliseconds()
	r.End = reason
	if n := r.Omitted % maxSamples; n > 0 {
		r.Samples = append(r.Samples[n:], r.Samples[:n]...)
	}
	return r
}

type destination struct {
	Repository string
	ID         int64
	Token      string
}

var repoPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_-][A-Za-z0-9_.-]{0,99}$`)
var tokenPattern = regexp.MustCompile(`^github_pat_[A-Za-z0-9_]{20,240}$`)
var logPattern = regexp.MustCompile(`^[0-9]{8}T[0-9]{6}Z-[a-f0-9]{16}-[a-f0-9]{64}\.json\.gz$`)

type diagnostics struct {
	mu      sync.Mutex
	dir     string
	dest    destination
	state   string
	playing bool
	cancel  context.CancelFunc
	wake    chan struct{}
	client  *http.Client
}

func privateRead(path string, limit int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > limit {
		return nil, errStorage
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, errStorage
	}
	defer f.Close()
	actual, err := f.Stat()
	if err != nil || !os.SameFile(info, actual) {
		return nil, errStorage
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(b)) > limit {
		return nil, errStorage
	}
	return b, nil
}

func writePrivate(dir, name string, data []byte) error {
	f, err := os.CreateTemp(dir, ".ml-private-")
	if err != nil {
		return errStorage
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err != nil || f.Sync() != nil || f.Close() != nil {
		f.Close()
		return errStorage
	}
	return os.Rename(f.Name(), filepath.Join(dir, name))
}

func newDiagnostics(dir string) *diagnostics {
	d := &diagnostics{dir: dir, wake: make(chan struct{}, 1), state: "off", client: &http.Client{
		Timeout: 12 * time.Second, Transport: &http.Transport{DisableKeepAlives: true, MaxResponseHeaderBytes: 32768},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
	b, err := privateRead(filepath.Join(dir, logConfig), 1024)
	var dest destination
	if err == nil && json.Unmarshal(b, &dest) == nil && dest.ID > 0 && repoPattern.MatchString(dest.Repository) && tokenPattern.MatchString(dest.Token) {
		d.dest = dest
		d.state = "ready"
		d.signal()
	}
	return d
}

// Fixed HTTPS origin and validated owner/name. Do not expose response bodies or credentials to the page.

func (d *diagnostics) request(ctx context.Context, dest destination, method, suffix string, body []byte) (int, []byte) {
	req, err := http.NewRequestWithContext(ctx, method, "https://api.github.com/repos/"+dest.Repository+suffix, bytes.NewReader(body))
	if err != nil {
		return 0, nil
	}
	req.Header.Set("Authorization", "Bearer "+dest.Token)
	limit := int64(128 * 1024)
	if method == "GET" && strings.HasPrefix(suffix, "/contents/") {
		req.Header.Set("Accept", "application/vnd.github.raw+json")
		limit = maxLogSize + 1
	} else {
		req.Header.Set("Accept", "application/vnd.github+json")
	}
	if method == "PUT" {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := d.client.Do(req)
	if err != nil {
		return 0, nil
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, limit))
	if err != nil {
		return 0, nil
	}
	return res.StatusCode, b
}

func (d *diagnostics) verify(ctx context.Context, dest destination) (int64, string) {
	code, b := d.request(ctx, dest, "GET", "", nil)
	if code != 200 {
		return 0, apiFailure(code)
	}
	var r struct {
		ID          int64
		FullName    string `json:"full_name"`
		Private     bool
		Archived    bool
		Visibility  string
		Permissions *struct{ Push bool }
	}
	if json.Unmarshal(b, &r) != nil || !r.Private || r.Visibility != "private" || r.Archived || r.ID <= 0 ||
		!strings.EqualFold(r.FullName, dest.Repository) || (dest.ID != 0 && dest.ID != r.ID) {
		return 0, "private"
	}
	if r.Permissions != nil && !r.Permissions.Push {
		return 0, "denied"
	}
	return r.ID, ""
}

func apiFailure(code int) string {
	if code == 401 || code == 403 || code == 404 {
		return "denied"
	}
	if code >= 300 && code < 400 {
		return "private"
	}
	return "retry"
}

func (d *diagnostics) upload(ctx context.Context, dest destination, name string, b []byte) string {
	if _, why := d.verify(ctx, dest); why != "" {
		return why
	}
	path := "/contents/sessions/" + name[:4] + "-" + name[4:6] + "-" + name[6:8] + "/" + name
	body, _ := json.Marshal(map[string]string{"message": "diagnostics: record Moonlight session", "content": base64.StdEncoding.EncodeToString(b)})
	code, _ := d.request(ctx, dest, "PUT", path, body)
	if code == 201 {
		return "sent"
	}
	if code == 422 || code == 409 {
		// A lost response can leave an already committed file. Do not overwrite.
		status, info := d.request(ctx, dest, "GET", path, nil)
		if status == 200 && bytes.Equal(info, b) {
			return "sent"
		}
	}
	return apiFailure(code)
}

func (d *diagnostics) signal() {
	select {
	case d.wake <- struct{}{}:
	default:
	}
}

// Queue filenames bind the bytes to the destination. Never retry against a different repository.

func logDigest(id int64, b []byte) string {
	h := sha256.New()
	fmt.Fprintf(h, "%d:", id)
	h.Write(b)
	return hex.EncodeToString(h.Sum(nil))
}

func (d *diagnostics) files() []string {
	entries, _ := os.ReadDir(d.dir)
	var files []string
	for _, entry := range entries {
		if !entry.Type().IsRegular() || !logPattern.MatchString(entry.Name()) {
			continue
		}
		f, err := entry.Info()
		if err != nil {
			continue
		}
		if time.Since(f.ModTime()) > 72*time.Hour {
			os.Remove(filepath.Join(d.dir, entry.Name()))
			continue
		}
		files = append(files, entry.Name())
	}
	sort.Strings(files)
	for len(files) > maxPending {
		os.Remove(filepath.Join(d.dir, files[0]))
		files = files[1:]
	}
	return files
}

func (d *diagnostics) status() event {
	d.mu.Lock()
	defer d.mu.Unlock()
	pending := 0
	if d.dest.ID != 0 {
		pending = len(d.files())
	}
	return event{"type": "log-status", "repository": d.dest.Repository, "state": d.state, "pending": pending}
}

func (d *diagnostics) configure(ctx context.Context, q command) event {
	if q.Op == "log-status" {
		return d.status()
	}
	if q.Op == "log-disable" {
		d.mu.Lock()
		if err := os.Remove(filepath.Join(d.dir, logConfig)); err != nil && !os.IsNotExist(err) {
			d.mu.Unlock()
			return event{"type": "log-error", "state": "storage"}
		}
		if d.cancel != nil {
			d.cancel()
		}
		d.dest = destination{}
		d.state = "off"
		for _, name := range d.files() {
			os.Remove(filepath.Join(d.dir, name))
		}
		d.mu.Unlock()
		return d.status()
	}
	if !repoPattern.MatchString(q.Repository) || !tokenPattern.MatchString(q.Token) {
		return event{"type": "log-error", "state": "invalid"}
	}
	dest := destination{Repository: q.Repository, Token: q.Token}
	id, why := d.verify(ctx, dest)
	if why != "" {
		return event{"type": "log-error", "state": why}
	}
	dest.ID = id
	d.mu.Lock()
	if d.dest.ID != 0 && d.dest.ID != id {
		d.mu.Unlock()
		return event{"type": "log-error", "state": "private"}
	}
	b, _ := json.Marshal(dest)
	if ctx.Err() != nil || writePrivate(d.dir, logConfig, b) != nil {
		d.mu.Unlock()
		return event{"type": "log-error", "state": "storage"}
	}
	d.dest = dest
	d.state = "ready"
	d.mu.Unlock()
	d.signal()
	return d.status()
}

func (d *diagnostics) begin() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.playing = true
	if d.cancel != nil {
		d.cancel()
	}
	return d.dest.ID > 0
}

func (d *diagnostics) end(r *streamLog, started time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.playing = false
	if d.dest.ID == 0 {
		return
	}
	defer d.signal()
	if r == nil {
		return
	}
	var buf bytes.Buffer
	w, _ := gzip.NewWriterLevel(&buf, gzip.BestSpeed)
	if json.NewEncoder(w).Encode(r) != nil || w.Close() != nil || buf.Len() > maxLogSize {
		d.state = "storage"
		return
	}
	var nonce [8]byte
	rand.Read(nonce[:])
	name := fmt.Sprintf("%s-%x-%s.json.gz", started.UTC().Format("20060102T150405Z"), nonce, logDigest(d.dest.ID, buf.Bytes()))
	if writePrivate(d.dir, name, buf.Bytes()) != nil {
		d.state = "storage"
		return
	}
	d.files()
	d.state = "pending"
}

func (d *diagnostics) flush(parent context.Context) {
	for parent.Err() == nil {
		d.mu.Lock()
		if d.playing || d.dest.ID == 0 {
			d.mu.Unlock()
			return
		}
		files := d.files()
		if len(files) == 0 {
			d.mu.Unlock()
			return
		}
		name := files[0]
		path := filepath.Join(d.dir, name)
		dest := d.dest
		b, err := privateRead(path, maxLogSize)
		if err != nil || !strings.HasSuffix(name, "-"+logDigest(dest.ID, b)+".json.gz") {
			// Never send an unreadable, corrupt or foreign report. Do not let
			// one such entry hold all later sessions in the retry queue.
			d.state = "storage"
			err = os.Remove(path)
			d.mu.Unlock()
			if err != nil {
				return
			}
			continue
		}
		ctx, cancel := context.WithTimeout(parent, 25*time.Second)
		d.cancel = cancel
		d.state = "sending"
		d.mu.Unlock()
		result := d.upload(ctx, dest, name, b)
		d.mu.Lock()
		d.cancel = nil
		if d.dest == dest {
			d.state = result
			if result == "sent" && os.Remove(path) != nil {
				d.state = "storage"
				result = "storage"
			}
		}
		d.mu.Unlock()
		cancel()
		if result != "sent" {
			return
		}
	}
}

func (d *diagnostics) run(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-d.wake:
		case <-ticker.C:
		}
		d.flush(ctx)
	}
}
