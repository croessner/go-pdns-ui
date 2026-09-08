package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHealthcheckURL(t *testing.T) {
	for _, tc := range []struct{ address, want string }{
		{":8080", "http://127.0.0.1:8080/login"},
		{"0.0.0.0:9090", "http://127.0.0.1:9090/login"},
		{"[::]:9090", "http://[::1]:9090/login"},
		{"127.0.0.2:9090", "http://127.0.0.2:9090/login"},
	} {
		t.Run(tc.address, func(t *testing.T) {
			got, err := healthcheckURL(tc.address)
			if err != nil || got != tc.want {
				t.Fatalf("got %q, %v; want %q", got, err, tc.want)
			}
		})
	}
	if _, err := healthcheckURL("invalid"); err == nil {
		t.Fatal("invalid address accepted")
	}
}

func TestHealthcheck(t *testing.T) {
	// A broken outbound proxy must not affect the local probe.
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	for _, status := range []int{http.StatusOK, http.StatusFound, http.StatusUnauthorized, http.StatusServiceUnavailable} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/login" || r.Method != http.MethodGet {
				t.Errorf("unexpected probe: %s %s", r.Method, r.URL.Path)
			}
			w.Header().Set("Location", "/login")
			w.WriteHeader(status)
		}))
		address := strings.TrimPrefix(srv.URL, "http://")
		err := healthcheck(address)
		srv.Close()
		if (err == nil) != (status == http.StatusOK) {
			t.Errorf("status %d: unexpected error %v", status, err)
		}
		if err := healthcheck(address); err == nil {
			t.Error("stopped server reported healthy")
		}
	}
}
