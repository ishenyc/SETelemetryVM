package vm

import (
	"regexp"
	"strconv"
	"strings"
)

type BrowserSignals map[string]string

func NewBrowserSignals(environment Environment, entropy *Entropy, engine Engine) BrowserSignals {
	downlinks := []float64{0.05, 0.1, 0.25, 0.5, 0.8, 1.55, 3, 5, 10}
	downlink := downlinks[entropy.Intn(len(downlinks))]
	rtt := 50 * (1 + entropy.Intn(20))
	effective := "4g"
	if rtt >= 600 || downlink < 1.6 {
		effective = "3g"
	}
	version := ""
	if match := regexp.MustCompile(`(?:Chrome|Chromium)/(\d+(?:\.\d+)*)`).FindStringSubmatch(environment.UserAgent); len(match) == 2 {
		version = match[1]
	} else if index := strings.LastIndex(environment.BrowserFamily, "-"); index >= 0 {
		version = environment.BrowserFamily[index+1:]
	}
	return BrowserSignals{
		"os":                        environment.OSName(),
		"browserFamily":             environment.BrowserName(),
		"browser_version":           version,
		"browserClassification":     "lts",
		"browser_classification_v2": "2024",
		"connection_rtt":            strconv.Itoa(rtt),
		"connection_downlink":       strconv.FormatFloat(downlink, 'f', -1, 64),
		"connection_effective_type": effective,
		"browser_timezone":          environment.Timezone,
		"engine":                    string(engine),
	}
}

func (s BrowserSignals) Receipt() map[string]any {
	return map[string]any{"schema": "se-telemetry-browser-signal-receipt.v1", "source": "profile_surface_plus_static_model", "values_sha256": canonicalDigest(s), "raw_values_redacted": true}
}
