package main

import (
	"fmt"
	"net"
	"net/http"
	"net/url"
	"time"
)

func healthcheckURL(address string) (string, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return "", fmt.Errorf("invalid listen address: %w", err)
	}
	switch host {
	case "", "0.0.0.0":
		host = "127.0.0.1"
	case "::":
		host = "::1"
	}
	u := url.URL{Scheme: "http", Host: net.JoinHostPort(host, port), Path: "/login"}
	return u.String(), nil
}

// healthcheck probes the local HTTP server without initializing external services.
func healthcheck(address string) error {
	target, err := healthcheckURL(address)
	if err != nil {
		return err
	}
	transport := &http.Transport{Proxy: nil}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport: transport,
		Timeout:   3 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	response, err := client.Get(target)
	if err != nil {
		return fmt.Errorf("HTTP healthcheck failed: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP healthcheck returned status %d", response.StatusCode)
	}
	return nil
}
