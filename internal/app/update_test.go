package app

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestNewerVersion(t *testing.T) {
	for _, c := range []struct {
		latest, current string
		want            bool
	}{
		{"0.7.3", "0.7.2", true}, {"0.10.0", "0.9.9", true}, {"1.0.0", "0.9.9", true},
		{"0.7.2", "0.7.2", false}, {"0.7.1", "0.7.2", false}, {"0.7.2", "dev", false}, {"x", "0.7.2", false},
	} {
		if got := newerVersion(c.latest, c.current); got != c.want {
			t.Errorf("newerVersion(%q, %q) = %v", c.latest, c.current, got)
		}
	}
}

func TestUpdateCheck(t *testing.T) {
	tag := "v0.8.0"
	gh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"tag_name":"` + tag + `","html_url":"https://example.com/x"}`))
	}))
	defer gh.Close()
	oldAPI, oldVersion := releaseAPI, Version
	releaseAPI, Version = gh.URL, "0.7.2"
	h := newHarness(t)
	t.Cleanup(func() { releaseAPI, Version = oldAPI, oldVersion })
	if code := h.call("POST", "/api/admin/update-check", nil, nil); code != 401 {
		t.Fatalf("without login = %d", code)
	}
	h.call("POST", "/api/setup", map[string]string{"code": "ABCD-EFGH", "username": "admin", "password": "0123456789"}, nil)
	var out struct {
		Latest, URL string
		Newer       bool
	}
	if code := h.call("POST", "/api/admin/update-check", nil, &out); code != 200 || !out.Newer || out.Latest != "0.8.0" || out.URL != releasesURL+"v0.8.0" {
		t.Fatalf("update check = %d %+v", code, out)
	}
	tag = "nightly"
	if code := h.call("POST", "/api/admin/update-check", nil, nil); code != 502 {
		t.Fatalf("unreadable tag = %d", code)
	}
}
