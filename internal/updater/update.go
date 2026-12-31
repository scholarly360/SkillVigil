// Package updater is the only network boundary. It receives no scan input.
package updater

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"time"

	"github.com/scholarly360/SkillVigil/internal/advisory"
)

const maxDownload int64 = 1 << 30
const attempts = 3

type Service struct {
	Transport http.RoundTripper
}

func (s Service) Update(ctx context.Context, path string, force bool, progress io.Writer) error {
	ctx, cancel := context.WithTimeout(ctx, 45*time.Minute)
	defer cancel()
	transport := s.Transport
	if transport == nil {
		tr := &http.Transport{
			TLSHandshakeTimeout:    15 * time.Second,
			ResponseHeaderTimeout:  30 * time.Second,
			IdleConnTimeout:        30 * time.Second,
			DisableCompression:     true,
			MaxResponseHeaderBytes: 64 << 10,
		}
		defer tr.CloseIdleConnections()
		transport = tr
	}
	client := &http.Client{Transport: transport, Timeout: 5 * time.Minute,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	n := 0
	err := advisory.Refresh(ctx, path, force, func(ctx context.Context, eco string, f *os.File) error {
		n++
		fmt.Fprintf(progress, "OSV [%d/%d] downloading %s\n", n, len(advisory.Ecosystems()), eco)
		for i := 0; ; i++ {
			if i > 0 {
				fmt.Fprintf(progress, "OSV %s retry %d\n", eco, i)
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-time.After(time.Duration(i) * 250 * time.Millisecond):
				}
				if err := f.Truncate(0); err != nil {
					return err
				}
				if _, err := f.Seek(0, io.SeekStart); err != nil {
					return err
				}
			}
			retry, err := download(ctx, client, eco, f, progress, maxDownload)
			if !retry || i == attempts-1 {
				if err != nil {
					fmt.Fprintf(progress, "OSV %s: %v\n", eco, err)
				}
				return err
			}
		}
	})
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errors.New("OSV update failed. Check connectivity, archive validity and cache access")
	}
	if n > 0 {
		fmt.Fprintln(progress, "OSV database verified and installed")
	}
	return nil
}

// Only fixed HTTPS endpoints are permitted. Redirects are never followed.
func download(ctx context.Context, client *http.Client, eco string, dst io.Writer, progress io.Writer, limit int64) (bool, error) {
	if !slices.Contains(advisory.Ecosystems(), eco) {
		return false, errors.New("unsupported snapshot")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, advisory.SnapshotURL(eco), nil)
	if err != nil || req.URL.Scheme != "https" || req.URL.Host != "osv-vulnerabilities.storage.googleapis.com" || req.URL.RawQuery != "" {
		return false, errors.New("invalid snapshot URL")
	}
	res, err := client.Do(req)
	if err != nil {
		return ctx.Err() == nil, errors.New("request failed")
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return res.StatusCode == 408 || res.StatusCode == 429 || res.StatusCode >= 500, fmt.Errorf("HTTP %d", res.StatusCode)
	}
	if res.ContentLength > limit {
		return false, errors.New("archive too large")
	}
	buf := make([]byte, 128<<10)
	var total int64
	next := int64(8 << 20)
	for {
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		n, readErr := res.Body.Read(buf)
		total += int64(n)
		if total > limit {
			return false, errors.New("archive too large")
		}
		if n > 0 {
			written, err := dst.Write(buf[:n])
			if err != nil || written != n {
				return false, errors.New("archive write failed")
			}
		}
		if total >= next {
			fmt.Fprintf(progress, "OSV %s %d MiB received\n", eco, total>>20)
			next += 8 << 20
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return true, errors.New("interrupted download")
		}
	}
	if total == 0 || res.ContentLength >= 0 && total != res.ContentLength {
		return true, errors.New("truncated archive")
	}
	fmt.Fprintf(progress, "OSV %s %d bytes received, validating\n", eco, total)
	return false, nil
}
