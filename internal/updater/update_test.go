package updater

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type transport func(*http.Request) (*http.Response, error)

func TestRejectUnlistedSnapshot(t *testing.T) {
	client := &http.Client{Transport: transport(func(*http.Request) (*http.Response, error) {
		t.Fatal("unlisted snapshot reached transport")
		return nil, io.ErrUnexpectedEOF
	})}
	if _, err := download(t.Context(), client, "npm/other", io.Discard, io.Discard, 4); err == nil {
		t.Fatal("accepted unknown ecosystem")
	}
}

func (f transport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestDownloadBounds(t *testing.T) {
	for _, tc := range []struct {
		name      string
		status    int
		length    int64
		body      string
		retry, ok bool
	}{
		{"at limit", 200, 4, "abcd", false, true},
		{"header over limit", 200, 5, "abcde", false, false},
		{"stream over limit", 200, -1, "abcde", false, false},
		{"chunked", 200, -1, "abc", false, true},
		{"truncated", 200, 4, "abc", true, false},
		{"empty", 200, 0, "", true, false},
		{"partial", 206, 3, "abc", false, false},
		{"not found", 404, 0, "", false, false},
		{"rate limit", 429, 0, "", true, false},
		{"temporary", 503, 0, "", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := &http.Client{Transport: transport(func(r *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: tc.status, ContentLength: tc.length, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
			})}
			var dst bytes.Buffer
			retry, err := download(t.Context(), client, "npm", &dst, io.Discard, 4)
			if retry != tc.retry || (err == nil) != tc.ok || dst.Len() > 4 || tc.ok && dst.String() != tc.body {
				t.Fatal(retry, err, dst.String())
			}
		})
	}
}

func TestNoRedirect(t *testing.T) {
	count := 0
	s := Service{Transport: transport(func(r *http.Request) (*http.Response, error) {
		count++
		return &http.Response{StatusCode: 302, Header: http.Header{"Location": []string{"https://invalid.example/not-osv"}}, Body: http.NoBody}, nil
	})}
	err := s.Update(t.Context(), filepath.Join(t.TempDir(), "db"), false, io.Discard)
	if err == nil || count != 1 {
		t.Fatal(err, count)
	}
}

func TestDeadline(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	s := Service{Transport: transport(func(r *http.Request) (*http.Response, error) {
		if _, ok := r.Context().Deadline(); !ok {
			t.Error("missing request deadline")
		}
		<-r.Context().Done()
		return nil, r.Context().Err()
	})}
	err := s.Update(ctx, filepath.Join(t.TempDir(), "db"), false, io.Discard)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
}
