package app

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// releaseAPI is asked only when an admin presses "Kiểm tra bản mới".
var releaseAPI = "https://api.github.com/repos/ngank491/draypulse/releases/latest"

const releasesURL = "https://github.com/ngank491/draypulse/releases/tag/"

func latestRelease(ctx context.Context) (string, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", releaseAPI, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "DrayPulse")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("GitHub trả lời %d", resp.StatusCode)
	}
	var out struct {
		Tag string `json:"tag_name"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil {
		return "", err
	}
	v := strings.TrimPrefix(out.Tag, "v")
	if parseVersion(v) == nil {
		return "", fmt.Errorf("không hiểu số phiên bản %q", out.Tag)
	}
	return v, nil
}

// parseVersion reads "1.2.3"; nil for anything else (such as "dev").
func parseVersion(v string) []int {
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return nil
	}
	out := make([]int, 3)
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return nil
		}
		out[i] = n
	}
	return out
}

func newerVersion(latest, current string) bool {
	l, c := parseVersion(latest), parseVersion(current)
	if l == nil || c == nil {
		return false
	}
	for i := range l {
		if l[i] != c[i] {
			return l[i] > c[i]
		}
	}
	return false
}

func (s *Server) updateCheck(w http.ResponseWriter, r *http.Request, u *User) {
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	latest, err := latestRelease(ctx)
	if err != nil {
		errJSON(w, 502, "không kiểm tra được bản mới: "+err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"current": Version, "latest": latest,
		"newer": newerVersion(latest, Version), "url": releasesURL + "v" + latest})
}
