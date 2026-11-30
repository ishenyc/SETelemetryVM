package vm

import (
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

func ProjectElementsContext(response map[string]any) (map[string]any, error) {
	sessionID := strings.TrimSpace(stringValue(response["session_id"]))
	configID := strings.TrimSpace(stringValue(response["config_id"]))
	if sessionID == "" || configID == "" {
		return nil, errors.New("elements_context_identity_missing")
	}
	assignments := map[string]string{}
	if experiments, ok := response["experiments_data"].(map[string]any); ok {
		if source, ok := experiments["experiment_assignments"].(map[string]any); ok {
			validName := regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
			for name, value := range source {
				if !validName.MatchString(name) {
					return nil, fmt.Errorf("elements_experiment_invalid:%s", name)
				}
				assignments[name] = stringValue(value)
			}
		}
	}
	methods := stringSlice(response["ordered_payment_method_types_and_wallets"])
	if len(methods) == 0 {
		if specs, ok := response["payment_method_specs"].([]any); ok {
			for _, item := range specs {
				if spec, ok := item.(map[string]any); ok && stringValue(spec["type"]) != "" {
					methods = append(methods, stringValue(spec["type"]))
				}
			}
		}
	}
	methods = uniqueStrings(methods)
	passive, _ := response["passive_captcha"].(map[string]any)
	siteKey := strings.TrimSpace(firstNonEmpty(stringValue(passive["site_key"]), stringValue(passive["sitekey"])))
	return map[string]any{
		"schema": "se-telemetry-elements-context.v1", "response_sha256": canonicalDigest(response),
		"session_id": sessionID, "config_id": configID,
		"object_id":   firstNonEmpty(stringValue(response["id"]), sessionID),
		"object_kind": firstNonEmpty(stringValue(response["object"]), "elements_session"),
		"object_type": stringValue(response["type"]), "object_livemode": boolValue(response["livemode"]),
		"merchant_id": stringValue(response["merchant_id"]), "merchant_country": stringValue(response["merchant_country"]),
		"merchant_currency": stringValue(response["merchant_currency"]), "managed_payments_enabled": boolValue(response["managed_payments_enabled"]),
		"experiment_assignments": assignments, "ordered_payment_method_types_and_wallets": methods,
		"passive_captcha_present": siteKey != "", "passive_captcha_site_key": siteKey,
		"passive_captcha_rqdata": stringValue(passive["rqdata"]), "browser_storage_strategies": storageStrategies(response),
	}, nil
}

func storageStrategies(response map[string]any) []string {
	value := response["browser_storage_strategies"]
	if value == nil {
		if link, ok := response["link_settings"].(map[string]any); ok {
			value = link["browser_storage_strategies"]
		}
	}
	values := stringSlice(value)
	valid := regexp.MustCompile(`^[a-z0-9_-]+$`)
	result := values[:0]
	for _, item := range values {
		if valid.MatchString(item) {
			result = append(result, item)
		}
	}
	return uniqueStrings(result)
}

func stringSlice(value any) []string {
	result := []string{}
	switch value := value.(type) {
	case string:
		result = strings.Fields(value)
	case []string:
		result = append(result, value...)
	case []any:
		for _, item := range value {
			if text := strings.TrimSpace(stringValue(item)); text != "" {
				result = append(result, text)
			}
		}
	}
	return result
}

func uniqueStrings(values []string) []string {
	seen := map[string]bool{}
	result := []string{}
	for _, value := range values {
		if value != "" && !seen[value] {
			seen[value] = true
			result = append(result, value)
		}
	}
	sort.Strings(result)
	return result
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}
