// reverge-http-fingerprint passively identifies technologies in one captured HTTP response.
package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"slices"
	"strings"
	"unicode"

	wappalyzer "github.com/projectdiscovery/wappalyzergo"
)

const (
	maxInputBytes   = 512 * 1024
	maxBodyBytes    = 256 * 1024
	maxHeaderBytes  = 32 * 1024
	maxHeaderNames  = 128
	maxTechnologies = 64
)

type observation struct {
	Headers map[string][]string `json:"headers"`
	Body    []byte              `json:"body_b64"`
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

type result struct {
	Technologies       []technology `json:"technologies"`
	TechnologyDetector detector     `json:"technology_detector"`
}

func readObservation(input io.Reader) (observation, error) {
	var captured observation
	payload, err := io.ReadAll(io.LimitReader(input, maxInputBytes+1))
	if err != nil {
		return captured, err
	}
	if len(payload) > maxInputBytes {
		return captured, fmt.Errorf("observation exceeds %d bytes", maxInputBytes)
	}
	if err := json.Unmarshal(payload, &captured); err != nil {
		return captured, fmt.Errorf("invalid HTTP observation: %w", err)
	}
	if len(captured.Body) > maxBodyBytes {
		return captured, fmt.Errorf("response body exceeds %d bytes", maxBodyBytes)
	}
	if len(captured.Headers) > maxHeaderNames {
		return captured, fmt.Errorf("response has more than %d header names", maxHeaderNames)
	}
	headerBytes := 0
	for name, values := range captured.Headers {
		headerBytes += len(name)
		for _, value := range values {
			headerBytes += len(value)
		}
	}
	if headerBytes > maxHeaderBytes {
		return captured, fmt.Errorf("response headers exceed %d bytes", maxHeaderBytes)
	}
	return captured, nil
}

func fingerprint(captured observation, wapp *wappalyzer.Wappalyze) []technology {
	matches := wapp.FingerprintWithInfo(captured.Headers, captured.Body)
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
	if len(value) > maxBytes || strings.ContainsFunc(value, unicode.IsControl) {
		return ""
	}
	return value
}

func engineVersion() (string, error) {
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, dependency := range info.Deps {
			if dependency.Path == "github.com/projectdiscovery/wappalyzergo" && dependency.Replace == nil {
				return dependency.Version, nil
			}
		}
	}
	return "", fmt.Errorf("could not identify the installed wappalyzergo module version")
}

func run(input io.Reader, output io.Writer) error {
	captured, err := readObservation(input)
	if err != nil {
		return err
	}
	version, err := engineVersion()
	if err != nil {
		return err
	}
	wapp, err := wappalyzer.New()
	if err != nil {
		return fmt.Errorf("load embedded fingerprints: %w", err)
	}
	digest := sha256.Sum256([]byte(wappalyzer.GetFingerprints()))
	return json.NewEncoder(output).Encode(result{
		Technologies: fingerprint(captured, wapp),
		TechnologyDetector: detector{
			Engine:        "wappalyzergo",
			Version:       version,
			RulesetSHA256: fmt.Sprintf("%x", digest),
		},
	})
}

func main() {
	if err := run(os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
