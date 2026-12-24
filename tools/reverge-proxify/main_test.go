package main

import (
	"bufio"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/andybalholm/brotli"
	"github.com/projectdiscovery/martian/v3"
	wappalyzer "github.com/projectdiscovery/wappalyzergo"
)

func testObserver(t *testing.T, limit int) (*observer, *observationWriter, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "observations.jsonl")
	writer, err := newObservationWriter(path, limit)
	if err != nil {
		t.Fatal(err)
	}
	wapp, err := wappalyzer.New()
	if err != nil {
		t.Fatal(err)
	}
	return &observer{
		writer: writer,
		wapp:   wapp,
		detector: detector{
			Engine:        "wappalyzergo",
			Version:       "v0.2.71",
			RulesetSHA256: strings.Repeat("a", 64),
		},
	}, writer, path
}

func TestSanitizedRequestURLRemovesSecrets(t *testing.T) {
	parsed, err := url.Parse("HTTPS://user:password@Example.test/a%20path?q=secret#fragment")
	if err != nil {
		t.Fatal(err)
	}
	request := &http.Request{URL: parsed, Host: "Example.test"}
	got, ok := sanitizedRequestURL(request)
	if !ok {
		t.Fatal("URL was rejected")
	}
	if got != "https://Example.test/a%20path" {
		t.Fatalf("sanitized URL = %q", got)
	}
}

func TestDecodeContentEncodings(t *testing.T) {
	want := []byte(strings.Repeat("fingerprint payload ", 200))
	tests := map[string]func([]byte) []byte{
		"gzip": func(input []byte) []byte {
			var output bytes.Buffer
			writer := gzip.NewWriter(&output)
			_, _ = writer.Write(input)
			_ = writer.Close()
			return output.Bytes()
		},
		"deflate": func(input []byte) []byte {
			var output bytes.Buffer
			writer := zlib.NewWriter(&output)
			_, _ = writer.Write(input)
			_ = writer.Close()
			return output.Bytes()
		},
		"raw-deflate": func(input []byte) []byte {
			var output bytes.Buffer
			writer, err := flate.NewWriter(&output, flate.DefaultCompression)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = writer.Write(input)
			_ = writer.Close()
			return output.Bytes()
		},
		"br": func(input []byte) []byte {
			var output bytes.Buffer
			writer := brotli.NewWriter(&output)
			_, _ = writer.Write(input)
			_ = writer.Close()
			return output.Bytes()
		},
	}
	for name, encode := range tests {
		t.Run(name, func(t *testing.T) {
			contentEncoding := name
			if name == "raw-deflate" {
				contentEncoding = "deflate"
			}
			if got := decodeContent(encode(want), contentEncoding); !bytes.Equal(got, want) {
				t.Fatalf("decoded %d bytes, want %d", len(got), len(want))
			}
		})
	}
}

func TestResponseObservationPreservesBodyAndFingerprints(t *testing.T) {
	capture, writer, path := testObserver(t, maxObservations)
	plainBody := []byte(`<html><script src="/jquery-3.7.1.min.js"></script></html>`)
	var compressed bytes.Buffer
	gzipWriter := gzip.NewWriter(&compressed)
	_, _ = gzipWriter.Write(plainBody)
	_ = gzipWriter.Close()
	wireBody := append([]byte(nil), compressed.Bytes()...)

	requestURL, err := url.Parse("https://user:password@example.test/app?q=token#fragment")
	if err != nil {
		t.Fatal(err)
	}
	state := &peerState{}
	state.set(&net.TCPAddr{IP: net.ParseIP("192.0.2.10"), Port: 443})
	request := (&http.Request{
		Method: http.MethodGet,
		URL:    requestURL,
		Host:   "vhost.example.test",
	}).WithContext(contextWithPeer(state))
	response := &http.Response{
		StatusCode:    http.StatusOK,
		ContentLength: int64(len(wireBody)),
		Header: http.Header{
			"Content-Type":     {"text/html"},
			"Content-Encoding": {"gzip"},
			"Server":           {"Microsoft-IIS/10.0"},
			"X-Powered-By":     {"ASP.NET"},
		},
		Body:    io.NopCloser(bytes.NewReader(wireBody)),
		Request: request,
	}
	if err := capture.onResponse(response, nil); err != nil {
		t.Fatal(err)
	}
	replayed, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(replayed, wireBody) {
		t.Fatal("response body changed during capture")
	}
	if err := writer.closeWithSummary("terminated"); err != nil {
		t.Fatal(err)
	}

	lines := readJSONLines(t, path)
	if len(lines) != 2 {
		t.Fatalf("got %d JSONL records", len(lines))
	}
	var got observation
	if err := json.Unmarshal(lines[0], &got); err != nil {
		t.Fatal(err)
	}
	if got.RequestedURL != "https://example.test/app" || got.EffectiveURL != got.RequestedURL {
		t.Fatalf("unexpected URLs: %+v", got)
	}
	if got.Method != http.MethodGet {
		t.Fatalf("unexpected request method: %q", got.Method)
	}
	if got.PeerIPv4 != "192.0.2.10" {
		t.Fatalf("peer IPv4 = %q", got.PeerIPv4)
	}
	if got.EffectiveHost != "vhost.example.test" {
		t.Fatalf("effective host = %q", got.EffectiveHost)
	}
	if got.ContentLength == nil || *got.ContentLength != len(wireBody) {
		t.Fatalf("content length = %v", got.ContentLength)
	}
	if !hasTechnology(got.Technologies, "IIS") || !hasTechnology(got.Technologies, "Microsoft ASP.NET") {
		t.Fatalf("technology matches = %+v", got.Technologies)
	}
}

func TestRequestTraceCapturesDirectIPv4(t *testing.T) {
	capture, writer, _ := testObserver(t, 1)
	defer writer.closeWithSummary("test")
	requestURL, _ := url.Parse("https://example.test/")
	request := &http.Request{Method: http.MethodGet, URL: requestURL, Host: "example.test"}
	connection := &testConn{remote: &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 12345}}
	buffer := bufio.NewReadWriter(bufio.NewReader(connection), bufio.NewWriter(connection))
	ctx, remove, err := martian.TestContext(request, connection, buffer)
	if err != nil {
		t.Fatal(err)
	}
	defer remove()
	if err := capture.onRequest(request, ctx); err != nil {
		t.Fatal(err)
	}
	trace := httptrace.ContextClientTrace(request.Context())
	if trace == nil || trace.GotConn == nil {
		t.Fatal("GotConn trace was not installed")
	}
	trace.GotConn(httptrace.GotConnInfo{Conn: &testConn{
		remote: &net.TCPAddr{IP: net.ParseIP("198.51.100.7"), Port: 443},
	}})
	state, ok := request.Context().Value(peerContextKey{}).(*peerState)
	if !ok || state.ipv4() != "198.51.100.7" {
		t.Fatalf("captured peer = %#v", state)
	}
}

func TestConnectResponseIsExcluded(t *testing.T) {
	capture, writer, path := testObserver(t, 1)
	requestURL, _ := url.Parse("https://example.test:443")
	response := &http.Response{
		StatusCode: http.StatusOK,
		Header:     make(http.Header),
		Body:       http.NoBody,
		Request:    &http.Request{Method: http.MethodConnect, URL: requestURL},
	}
	if err := capture.onResponse(response, nil); err != nil {
		t.Fatal(err)
	}
	if err := writer.closeWithSummary("terminated"); err != nil {
		t.Fatal(err)
	}
	lines := readJSONLines(t, path)
	if len(lines) != 1 {
		t.Fatalf("CONNECT produced %d records", len(lines))
	}
	var got summary
	if err := json.Unmarshal(lines[0], &got); err != nil {
		t.Fatal(err)
	}
	if got.Captured != 0 || got.Dropped != 0 {
		t.Fatalf("summary = %+v", got)
	}
}

func TestWriterBoundsObservationsAndReportsDropped(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bounded.jsonl")
	writer, err := newObservationWriter(path, 1)
	if err != nil {
		t.Fatal(err)
	}
	if !writer.reserve("first") {
		t.Fatal("first reservation failed")
	}
	writer.write(observation{Version: 1, RequestedURL: "https://example.test/", EffectiveURL: "https://example.test/", Status: 200})
	if writer.reserve("second") {
		t.Fatal("second reservation exceeded the bound")
	}
	if err := writer.closeWithSummary("terminated"); err != nil {
		t.Fatal(err)
	}
	lines := readJSONLines(t, path)
	if len(lines) != 2 {
		t.Fatalf("got %d records", len(lines))
	}
	var got summary
	if err := json.Unmarshal(lines[1], &got); err != nil {
		t.Fatal(err)
	}
	if got.Captured != 1 || got.Dropped != 1 || !got.Truncated {
		t.Fatalf("summary = %+v", got)
	}
}

func TestWriterDeduplicatesBeforeApplyingLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "deduplicated.jsonl")
	writer, err := newObservationWriter(path, 2)
	if err != nil {
		t.Fatal(err)
	}
	if !writer.reserve("same") {
		t.Fatal("first reservation failed")
	}
	writer.write(observation{Version: 1, RequestedURL: "https://example.test/", EffectiveURL: "https://example.test/", Status: 200})
	if writer.reserve("same") {
		t.Fatal("duplicate reservation was accepted")
	}
	if err := writer.closeWithSummary("terminated"); err != nil {
		t.Fatal(err)
	}
	lines := readJSONLines(t, path)
	var got summary
	if err := json.Unmarshal(lines[1], &got); err != nil {
		t.Fatal(err)
	}
	if got.Captured != 1 || got.Deduplicated != 1 || got.Dropped != 0 || got.Truncated {
		t.Fatalf("summary = %+v", got)
	}
}

func TestReadyFileAndLoopbackValidation(t *testing.T) {
	if err := validateListener("127.0.0.1:18080"); err != nil {
		t.Fatal(err)
	}
	for _, address := range []string{"0.0.0.0:18080", "127.0.0.1:0", "127.0.0.1:not-a-port", "localhost:18080"} {
		if err := validateListener(address); err == nil {
			t.Fatalf("accepted listener %q", address)
		}
	}
	path := filepath.Join(t.TempDir(), "run", "ready.json")
	if err := writeReadyFile(path, "127.0.0.1:18080"); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var ready map[string]any
	if err := json.Unmarshal(data, &ready); err != nil {
		t.Fatal(err)
	}
	if ready["http_addr"] != "127.0.0.1:18080" {
		t.Fatalf("ready file = %s", data)
	}
	if ready["type"] != "ready" || ready["version"] != toolVersion {
		t.Fatalf("ready file = %s", data)
	}
}

func contextWithPeer(state *peerState) context.Context {
	return context.WithValue(context.Background(), peerContextKey{}, state)
}

func hasTechnology(technologies []technology, product string) bool {
	for _, match := range technologies {
		if match.Product == product {
			return true
		}
	}
	return false
}

func readJSONLines(t *testing.T, path string) [][]byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil
	}
	return bytes.Split(trimmed, []byte("\n"))
}

type testConn struct {
	remote net.Addr
}

func (connection *testConn) Read([]byte) (int, error)         { return 0, io.EOF }
func (connection *testConn) Write(data []byte) (int, error)   { return len(data), nil }
func (connection *testConn) Close() error                     { return nil }
func (connection *testConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (connection *testConn) RemoteAddr() net.Addr             { return connection.remote }
func (connection *testConn) SetDeadline(time.Time) error      { return nil }
func (connection *testConn) SetReadDeadline(time.Time) error  { return nil }
func (connection *testConn) SetWriteDeadline(time.Time) error { return nil }
