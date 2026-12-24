package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	wappalyzer "github.com/projectdiscovery/wappalyzergo"
)

func TestFingerprintCapturedResponse(t *testing.T) {
	wapp, err := wappalyzer.New()
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(observation{
		Headers: map[string][]string{
			"Server":       {"nginx/1.25.2"},
			"Content-Type": {"text/html"},
			"X-Powered-By": {"PHP/8.3.6"},
		},
		Body: []byte(`<html><head><script src="https://example.invalid/jquery-3.7.1.min.js"></script></head></html>`),
	})
	if err != nil {
		t.Fatal(err)
	}
	captured, err := readObservation(bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	want := []technology{
		{Product: "Nginx", Version: "1.25.2", CPE: "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*"},
		{Product: "PHP", Version: "8.3.6", CPE: "cpe:2.3:a:php:php:*:*:*:*:*:*:*:*"},
		{Product: "jQuery", Version: "3.7.1", CPE: "cpe:2.3:a:jquery:jquery:*:*:*:*:*:*:*:*"},
	}
	if got := fingerprint(captured, wapp); !slices.Equal(got, want) {
		t.Fatalf("fingerprint returned %+v, want %+v", got, want)
	}
}

func TestFingerprintIISResponseHeaders(t *testing.T) {
	wapp, err := wappalyzer.New()
	if err != nil {
		t.Fatal(err)
	}
	captured := observation{
		Headers: map[string][]string{
			"Server":       {"Microsoft-IIS/10.0"},
			"Content-Type": {"text/html"},
			"X-Powered-By": {"ASP.NET"},
		},
	}
	want := []technology{
		{Product: "IIS", Version: "10.0", CPE: "cpe:2.3:a:microsoft:internet_information_server:*:*:*:*:*:*:*:*"},
		{Product: "Microsoft ASP.NET", CPE: "cpe:2.3:a:microsoft:asp.net:*:*:*:*:*:*:*:*"},
		{Product: "Windows Server"},
	}
	if got := fingerprint(captured, wapp); !slices.Equal(got, want) {
		t.Fatalf("fingerprint returned %+v, want %+v", got, want)
	}
}

func TestReadObservationRejectsOversizedInput(t *testing.T) {
	for _, tc := range []struct {
		name string
		obs  observation
		want string
	}{
		{
			name: "oversized body",
			obs:  observation{Body: make([]byte, maxBodyBytes+1)},
			want: "response body exceeds",
		},
		{
			name: "oversized headers",
			obs:  observation{Headers: map[string][]string{"Server": {strings.Repeat("a", maxHeaderBytes)}}},
			want: "response headers exceed",
		},
		{
			name: "oversized payload",
			obs:  observation{Body: make([]byte, maxInputBytes)},
			want: "observation exceeds",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			payload, err := json.Marshal(tc.obs)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := readObservation(bytes.NewReader(payload)); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected %q error, got %v", tc.want, err)
			}
		})
	}

	headers := make(map[string][]string, maxHeaderNames+1)
	for i := range maxHeaderNames + 1 {
		headers[fmt.Sprintf("X-Header-%d", i)] = []string{"value"}
	}
	payload, err := json.Marshal(observation{Headers: headers})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := readObservation(bytes.NewReader(payload)); err == nil || !strings.Contains(err.Error(), "header names") {
		t.Fatalf("expected a header count error, got %v", err)
	}
}
