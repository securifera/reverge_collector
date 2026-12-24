// reverge-proxify captures bounded, target-relevant HTTP metadata for one
// Reverge collector execution chain.
package main

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"

	"github.com/andybalholm/brotli"
	"github.com/projectdiscovery/martian/v3"
	"github.com/projectdiscovery/proxify"
	"github.com/projectdiscovery/proxify/pkg/certs"
	"github.com/projectdiscovery/proxify/pkg/logger/elastic"
	"github.com/projectdiscovery/proxify/pkg/logger/kafka"
	proxifytypes "github.com/projectdiscovery/proxify/pkg/types"
	wappalyzer "github.com/projectdiscovery/wappalyzergo"
)

const (
	maxBodyBytes       = 256 * 1024
	maxHeaderBytes     = 32 * 1024
	maxHeaderNames     = 128
	maxTechnologies    = 64
	maxObservations    = 256
	maxURLBytes        = 4096
	maxPathBytes       = 2048
	maxHostHeaderBytes = 255
	maxContentLength   = 2_147_483_647
	listenerWait       = 10 * time.Second
	toolVersion        = "v0.1.0"
)

type options struct {
	httpAddr      string
	configDir     string
	observations  string
	readyFile     string
	outCA         string
	readyDeadline time.Duration
}

type technology struct {
	Product string `json:"product"`
	Version string `json:"version,omitempty"`
	CPE     string `json:"cpe,omitempty"`
}

type detector struct {
	Engine        string `json:"engine"`
	Version       string `json:"version"`
	RulesetSHA256 string `json:"ruleset_sha256"`
}

type observation struct {
	Version            int          `json:"version"`
	Method             string       `json:"method,omitempty"`
	RequestedURL       string       `json:"requested_url"`
	EffectiveURL       string       `json:"effective_url"`
	Status             int          `json:"status"`
	PeerIPv4           string       `json:"peer_ipv4,omitempty"`
	EffectiveHost      string       `json:"effective_host_header,omitempty"`
	ContentLength      *int         `json:"content_length,omitempty"`
	Technologies       []technology `json:"technologies,omitempty"`
	TechnologyDetector detector     `json:"technology_detector"`
}

type summary struct {
	Type         string `json:"type"`
	Version      int    `json:"version"`
	Captured     int    `json:"captured"`
	Dropped      int    `json:"dropped"`
	Deduplicated int    `json:"deduplicated"`
	Truncated    bool   `json:"truncated"`
	Reason       string `json:"reason"`
	WriteError   string `json:"write_error,omitempty"`
}

type observationWriter struct {
	mu       sync.Mutex
	file     *os.File
	limit    int
	reserved int
	written  int
	dropped  int
	deduped  int
	seen     map[string]struct{}
	closed   bool
	writeErr error
}

func newObservationWriter(path string, limit int) (*observationWriter, error) {
	if path == "" {
		return nil, errors.New("observation path is required")
	}
	if limit < 1 {
		return nil, errors.New("observation limit must be positive")
	}
	parent := filepath.Dir(path)
	if err := os.MkdirAll(parent, 0700); err != nil {
		return nil, fmt.Errorf("create observation directory: %w", err)
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		return nil, fmt.Errorf("open observation file: %w", err)
	}
	return &observationWriter{file: file, limit: limit, seen: make(map[string]struct{})}, nil
}

func (writer *observationWriter) reserve(key string) bool {
	writer.mu.Lock()
	defer writer.mu.Unlock()
	if writer.closed {
		writer.dropped++
		return false
	}
	if _, exists := writer.seen[key]; exists {
		writer.deduped++
		return false
	}
	if writer.reserved >= writer.limit {
		writer.dropped++
		return false
	}
	writer.seen[key] = struct{}{}
	writer.reserved++
	return true
}

func (writer *observationWriter) write(value observation) {
	writer.mu.Lock()
	defer writer.mu.Unlock()
	if writer.closed {
		writer.dropped++
		return
	}
	if err := json.NewEncoder(writer.file).Encode(value); err != nil {
		if writer.writeErr == nil {
			writer.writeErr = err
		}
		return
	}
	writer.written++
}

func (writer *observationWriter) closeWithSummary(reason string) error {
	writer.mu.Lock()
	defer writer.mu.Unlock()
	if writer.closed {
		return writer.writeErr
	}
	pending := writer.reserved - writer.written
	dropped := writer.dropped + pending
	record := summary{
		Type:         "summary",
		Version:      1,
		Captured:     writer.written,
		Dropped:      dropped,
		Deduplicated: writer.deduped,
		Truncated:    dropped > 0,
		Reason:       reason,
	}
	if writer.writeErr != nil {
		record.WriteError = writer.writeErr.Error()
	}
	if err := json.NewEncoder(writer.file).Encode(record); err != nil && writer.writeErr == nil {
		writer.writeErr = err
	}
	if err := writer.file.Sync(); err != nil && writer.writeErr == nil {
		writer.writeErr = err
	}
	if err := writer.file.Close(); err != nil && writer.writeErr == nil {
		writer.writeErr = err
	}
	writer.closed = true
	return writer.writeErr
}

type peerContextKey struct{}

type peerState struct {
	mu   sync.Mutex
	addr net.Addr
}

func (state *peerState) set(addr net.Addr) {
	state.mu.Lock()
	state.addr = addr
	state.mu.Unlock()
}

func (state *peerState) ipv4() string {
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.addr == nil {
		return ""
	}
	var host string
	switch addr := state.addr.(type) {
	case *net.TCPAddr:
		if addr.IP.To4() == nil {
			return ""
		}
		return addr.IP.String()
	default:
		parsedHost, _, err := net.SplitHostPort(state.addr.String())
		if err != nil {
			return ""
		}
		host = parsedHost
	}
	ip := net.ParseIP(host)
	if ip == nil || ip.To4() == nil {
		return ""
	}
	return ip.String()
}

type observer struct {
	writer   *observationWriter
	wapp     *wappalyzer.Wappalyze
	detector detector
	wappMu   sync.Mutex
}

func newObserver(writer *observationWriter) (*observer, error) {
	wapp, err := wappalyzer.New()
	if err != nil {
		return nil, fmt.Errorf("load embedded fingerprints: %w", err)
	}
	version, err := engineVersion()
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256([]byte(wappalyzer.GetFingerprints()))
	return &observer{
		writer: writer,
		wapp:   wapp,
		detector: detector{
			Engine:        "wappalyzergo",
			Version:       version,
			RulesetSHA256: fmt.Sprintf("%x", digest),
		},
	}, nil
}

func (capture *observer) onRequest(req *http.Request, ctx *martian.Context) error {
	state := &peerState{}
	trace := &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			if info.Conn != nil {
				state.set(info.Conn.RemoteAddr())
			}
		},
	}
	reqContext := context.WithValue(req.Context(), peerContextKey{}, state)
	*req = *req.WithContext(httptrace.WithClientTrace(reqContext, trace))
	ctx.Set("user-data", proxifytypes.UserData{Host: req.Host})
	return nil
}

func (capture *observer) onResponse(resp *http.Response, _ *martian.Context) error {
	if resp == nil || resp.Request == nil || resp.Request.Method == http.MethodConnect {
		return nil
	}
	cleanURL, ok := sanitizedRequestURL(resp.Request)
	if !ok {
		return nil
	}
	if resp.StatusCode < 100 || resp.StatusCode > 599 {
		return nil
	}
	record := observation{
		Version:            1,
		Method:             resp.Request.Method,
		RequestedURL:       cleanURL,
		EffectiveURL:       cleanURL,
		Status:             resp.StatusCode,
		TechnologyDetector: capture.detector,
	}
	if host := boundedField(resp.Request.Host, maxHostHeaderBytes); host != "" {
		record.EffectiveHost = host
	}
	if resp.ContentLength >= 0 && resp.ContentLength <= maxContentLength {
		length := int(resp.ContentLength)
		record.ContentLength = &length
	}
	if state, ok := resp.Request.Context().Value(peerContextKey{}).(*peerState); ok {
		record.PeerIPv4 = state.ipv4()
	}
	identity := strings.Join([]string{
		record.Method,
		record.EffectiveURL,
		record.PeerIPv4,
		record.EffectiveHost,
		fmt.Sprint(record.Status),
	}, "\x00")
	if !capture.writer.reserve(identity) {
		return nil
	}

	headers := boundedHeaders(resp.Header)
	finalize := func(body []byte) {
		body = decodeContent(body, resp.Header.Get("Content-Encoding"))
		capture.wappMu.Lock()
		record.Technologies = fingerprint(headers, body, capture.wapp)
		capture.wappMu.Unlock()
		capture.writer.write(record)
	}
	if resp.Body == nil || resp.Body == http.NoBody || !fingerprintMediaType(resp.Header.Get("Content-Type")) {
		finalize(nil)
		return nil
	}
	resp.Body = &captureReadCloser{
		source:   resp.Body,
		limit:    maxBodyBytes,
		finalize: finalize,
	}
	return nil
}

type captureReadCloser struct {
	source   io.ReadCloser
	limit    int
	buffer   bytes.Buffer
	finalize func([]byte)
	once     sync.Once
}

func (body *captureReadCloser) Read(output []byte) (int, error) {
	count, err := body.source.Read(output)
	if count > 0 && body.buffer.Len() < body.limit {
		remaining := body.limit - body.buffer.Len()
		if count < remaining {
			remaining = count
		}
		_, _ = body.buffer.Write(output[:remaining])
	}
	if err == io.EOF {
		body.finish()
	}
	return count, err
}

func (body *captureReadCloser) Close() error {
	err := body.source.Close()
	body.finish()
	return err
}

func (body *captureReadCloser) finish() {
	body.once.Do(func() {
		body.finalize(body.buffer.Bytes())
	})
}

func fingerprintMediaType(value string) bool {
	mediaType := strings.ToLower(strings.TrimSpace(strings.SplitN(value, ";", 2)[0]))
	return mediaType == "" || strings.HasPrefix(mediaType, "text/") || mediaType == "application/xhtml+xml"
}

func decodeContent(input []byte, contentEncoding string) []byte {
	data := input
	encodings := strings.Split(contentEncoding, ",")
	for index := len(encodings) - 1; index >= 0; index-- {
		encoding := strings.ToLower(strings.TrimSpace(encodings[index]))
		if encoding == "" || encoding == "identity" {
			continue
		}
		decoded, ok := decodeOne(data, encoding)
		if !ok {
			return nil
		}
		data = decoded
	}
	if len(data) > maxBodyBytes {
		data = data[:maxBodyBytes]
	}
	return data
}

func decodeOne(input []byte, encoding string) ([]byte, bool) {
	var reader io.Reader
	var closer io.Closer
	switch encoding {
	case "gzip", "x-gzip":
		gzipReader, err := gzip.NewReader(bytes.NewReader(input))
		if err != nil {
			return nil, false
		}
		reader, closer = gzipReader, gzipReader
	case "deflate":
		zlibReader, err := zlib.NewReader(bytes.NewReader(input))
		if err == nil {
			reader, closer = zlibReader, zlibReader
		} else {
			flateReader := flate.NewReader(bytes.NewReader(input))
			reader, closer = flateReader, flateReader
		}
	case "br":
		reader = brotli.NewReader(bytes.NewReader(input))
	default:
		return nil, false
	}
	if closer != nil {
		defer closer.Close()
	}
	decoded, _ := io.ReadAll(io.LimitReader(reader, maxBodyBytes))
	return decoded, true
}

func boundedHeaders(headers http.Header) map[string][]string {
	names := make([]string, 0, len(headers))
	for name := range headers {
		names = append(names, name)
	}
	slices.Sort(names)
	result := make(map[string][]string, min(len(names), maxHeaderNames))
	used := 0
	for _, name := range names {
		if len(result) == maxHeaderNames {
			break
		}
		if name == "" || used+len(name) > maxHeaderBytes {
			continue
		}
		remaining := maxHeaderBytes - used - len(name)
		values := make([]string, 0, len(headers[name]))
		for _, value := range headers[name] {
			if len(value) > remaining {
				break
			}
			values = append(values, value)
			remaining -= len(value)
		}
		if len(values) == 0 && len(headers[name]) > 0 {
			continue
		}
		result[name] = values
		used = maxHeaderBytes - remaining
	}
	return result
}

func fingerprint(headers map[string][]string, body []byte, wapp *wappalyzer.Wappalyze) []technology {
	matches := wapp.FingerprintWithInfo(headers, body)
	names := make([]string, 0, len(matches))
	for name := range matches {
		names = append(names, name)
	}
	slices.Sort(names)
	technologies := make([]technology, 0, min(len(names), maxTechnologies))
	for _, name := range names {
		product, version, _ := strings.Cut(name, ":")
		product = boundedField(product, 256)
		if product == "" {
			continue
		}
		technologies = append(technologies, technology{
			Product: product,
			Version: boundedField(version, 64),
			CPE:     boundedField(matches[name].CPE, 512),
		})
		if len(technologies) == maxTechnologies {
			break
		}
	}
	return technologies
}

func boundedField(value string, maxBytes int) string {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > maxBytes || strings.ContainsFunc(value, unicode.IsControl) {
		return ""
	}
	return value
}

func sanitizedRequestURL(req *http.Request) (string, bool) {
	if req.URL == nil {
		return "", false
	}
	clean := *req.URL
	clean.Scheme = strings.ToLower(clean.Scheme)
	if clean.Scheme != "http" && clean.Scheme != "https" {
		return "", false
	}
	if clean.Host == "" {
		clean.Host = req.Host
	}
	if clean.Host == "" {
		return "", false
	}
	if clean.Path == "" {
		clean.Path = "/"
	}
	if len(clean.EscapedPath()) > maxPathBytes {
		return "", false
	}
	clean.User = nil
	clean.RawQuery = ""
	clean.ForceQuery = false
	clean.Fragment = ""
	clean.RawFragment = ""
	value := clean.String()
	if len(value) > maxURLBytes || strings.ContainsFunc(value, unicode.IsControl) {
		return "", false
	}
	parsed, err := url.ParseRequestURI(value)
	if err != nil || parsed.Host == "" {
		return "", false
	}
	return value, true
}

func engineVersion() (string, error) {
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, dependency := range info.Deps {
			if dependency.Path == "github.com/projectdiscovery/wappalyzergo" && dependency.Replace == nil {
				return dependency.Version, nil
			}
		}
	}
	return "", errors.New("could not identify the installed wappalyzergo module version")
}

func parseOptions() options {
	parsed := options{readyDeadline: listenerWait}
	flag.StringVar(&parsed.httpAddr, "http-addr", "127.0.0.1:18888", "numeric loopback HTTP proxy address")
	flag.StringVar(&parsed.configDir, "config-directory", "/etc/reverge-proxify", "CA and proxy configuration directory")
	flag.StringVar(&parsed.observations, "observations", "", "Reverge observation JSONL path")
	flag.StringVar(&parsed.readyFile, "ready-file", "", "file written atomically after the listener is ready")
	flag.StringVar(&parsed.outCA, "out-ca", "", "generate or export the interception CA and exit")
	flag.Parse()
	return parsed
}

func validateListener(address string) error {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("invalid HTTP listener: %w", err)
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return errors.New("HTTP listener must use a numeric loopback address")
	}
	portNumber, err := strconv.Atoi(port)
	if err != nil || portNumber < 1 || portNumber > 65535 {
		return errors.New("HTTP listener must use a nonzero port")
	}
	return nil
}

func waitForListener(address string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		connection, err := net.DialTimeout("tcp", address, 100*time.Millisecond)
		if err == nil {
			_ = connection.Close()
			return nil
		}
		time.Sleep(25 * time.Millisecond)
	}
	return fmt.Errorf("proxy listener %s was not ready within %s", address, timeout)
}

func writeReadyFile(path, address string) error {
	if path == "" {
		return errors.New("ready file path is required")
	}
	parent := filepath.Dir(path)
	if err := os.MkdirAll(parent, 0700); err != nil {
		return fmt.Errorf("create ready directory: %w", err)
	}
	temporary, err := os.CreateTemp(parent, ".reverge-proxify-ready-*")
	if err != nil {
		return fmt.Errorf("create temporary ready file: %w", err)
	}
	temporaryName := temporary.Name()
	defer os.Remove(temporaryName)
	if err := temporary.Chmod(0600); err != nil {
		_ = temporary.Close()
		return err
	}
	payload := map[string]any{
		"type":      "ready",
		"version":   toolVersion,
		"http_addr": address,
		"pid":       os.Getpid(),
	}
	if err := json.NewEncoder(temporary).Encode(payload); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	if err := os.Rename(temporaryName, path); err != nil {
		return fmt.Errorf("publish ready file: %w", err)
	}
	return nil
}

func run(parsed options) error {
	if parsed.configDir == "" {
		return errors.New("configuration directory is required")
	}
	if err := os.MkdirAll(parsed.configDir, 0700); err != nil {
		return fmt.Errorf("create configuration directory: %w", err)
	}
	if err := certs.LoadCerts(parsed.configDir); err != nil {
		return fmt.Errorf("load interception CA: %w", err)
	}
	if parsed.outCA != "" {
		if err := certs.SaveCAToFile(parsed.outCA); err != nil {
			return fmt.Errorf("save interception CA: %w", err)
		}
		return nil
	}
	if err := validateListener(parsed.httpAddr); err != nil {
		return err
	}
	if parsed.readyFile == "" {
		return errors.New("ready file path is required")
	}

	writer, err := newObservationWriter(parsed.observations, maxObservations)
	if err != nil {
		return err
	}
	capture, err := newObserver(writer)
	if err != nil {
		_ = writer.closeWithSummary("startup_error")
		return err
	}
	proxyServer, err := proxify.NewProxy(&proxify.Options{
		Directory:           parsed.configDir,
		CertCacheSize:       256,
		Verbosity:           proxifytypes.VerbositySilent,
		ListenAddrHTTP:      parsed.httpAddr,
		ListenAddrSocks5:    "",
		OutputFormat:        "",
		OnRequestCallback:   capture.onRequest,
		OnResponseCallback:  capture.onResponse,
		Elastic:             &elastic.Options{},
		Kafka:               &kafka.Options{},
		UpstreamHTTPProxies: nil,
	})
	if err != nil {
		_ = writer.closeWithSummary("startup_error")
		return fmt.Errorf("create proxy: %w", err)
	}

	proxyErrors := make(chan error, 1)
	go func() {
		proxyErrors <- proxyServer.Run()
	}()
	if err := waitForListener(parsed.httpAddr, parsed.readyDeadline); err != nil {
		_ = writer.closeWithSummary("startup_error")
		return err
	}
	if err := writeReadyFile(parsed.readyFile, parsed.httpAddr); err != nil {
		_ = writer.closeWithSummary("startup_error")
		return err
	}

	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(signals)
	select {
	case received := <-signals:
		return writer.closeWithSummary(strings.ToLower(received.String()))
	case proxyErr := <-proxyErrors:
		closeErr := writer.closeWithSummary("proxy_exit")
		if proxyErr != nil {
			return proxyErr
		}
		return closeErr
	}
}

func main() {
	if err := run(parseOptions()); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
