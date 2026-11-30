package vm

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const normalFieldLimit = 8_000
const largeFieldLimit = 30_720

var globalExemptions = map[string]bool{
	"event_count": true, "key": true, "event": true, "version": true, "event_id": true,
	"session_id": true, "logger_id": true, "elements_group_id": true, "elements_session_id": true,
	"stripe_js_id": true, "stripe_obj_id": true, "element_id": true, "checkout_config_id": true,
	"payment_page_id": true, "site_key": true, "amount": true, "controller_load_time": true,
	"frame_width": true, "load_timestamp": true, "duration": true, "elapsed_time": true,
}

type ValidationResult struct {
	Payload OrderedObject
	Status  string
	Issues  []string
}

func ValidateAndAbridge(name string, event OrderedObject, mode string, exemptions map[string]bool) ValidationResult {
	issues := validateEvent(name, event)
	return validateAndAbridge(name, event, mode, exemptions, issues)
}

func ValidateAndAbridgeWithCatalog(name string, event OrderedObject, mode string, exemptions map[string]bool, catalog SchemaCatalog) ValidationResult {
	issues := validateEvent(name, event)
	if definition := catalog.Definition(name); len(definition) > 0 {
		issues = validateDefinition(event, definition)
	}
	return validateAndAbridge(name, event, mode, exemptions, issues)
}

func validateAndAbridge(name string, event OrderedObject, mode string, exemptions map[string]bool, issues []string) ValidationResult {
	status := "passed"
	if len(issues) > 0 {
		status = "failed"
		if mode == "redact" || mode == "only-report" {
			status = "redacted"
		}
	}
	flattened := OrderedObject{}
	for _, field := range event {
		flattenOrdered(field.Name, field.Value, &flattened)
	}
	payload := OrderedObject{}
	for _, field := range flattened {
		key := field.Name
		value := scalarWireString(field.Value)
		if key != "created" && key != "client_id" && key != "batching_enabled" && key != "schema_validation" {
			value = sanitizeField(key, value, exemptions[key])
		}
		payload = append(payload, Field{Name: key, Value: value})
	}
	payload = append(payload, Field{Name: "schema_validation", Value: status})
	return ValidationResult{Payload: payload, Status: status, Issues: issues}
}

func validateDefinition(event OrderedObject, definition map[string]string) []string {
	fields := map[string]any{}
	for _, field := range event {
		fields[field.Name] = field.Value
	}
	issues := []string{}
	for name, kind := range definition {
		optional := strings.HasPrefix(kind, "?")
		kind = strings.TrimPrefix(kind, "?")
		value, present := fields[name]
		if !present || value == nil {
			if !optional {
				issues = append(issues, name+":required")
			}
			continue
		}
		if !matchesSchemaType(value, kind) {
			issues = append(issues, name+":type:"+kind)
		}
	}
	sort.Strings(issues)
	return issues
}

func matchesSchemaType(value any, kind string) bool {
	switch kind {
	case "string":
		_, ok := value.(string)
		return ok
	case "number":
		switch value.(type) {
		case int, int32, int64, float32, float64:
			return true
		}
	case "wire_number":
		if matchesSchemaType(value, "number") {
			return true
		}
		_, err := strconv.ParseFloat(stringValue(value), 64)
		return err == nil
	case "bool":
		_, ok := value.(bool)
		return ok
	case "wire_bool":
		if _, ok := value.(bool); ok {
			return true
		}
		return stringValue(value) == "true" || stringValue(value) == "false"
	case "array":
		switch value.(type) {
		case []any, []string, map[string]any, map[string]string, OrderedObject:
			return true
		}
	default:
		return true
	}
	return false
}

func flattenOrdered(prefix string, value any, output *OrderedObject) {
	switch value := value.(type) {
	case OrderedObject:
		for _, field := range value {
			flattenOrdered(prefix+"-"+field.Name, field.Value, output)
		}
	case map[string]any:
		for _, key := range jsOwnKeys(value) {
			flattenOrdered(prefix+"-"+key, value[key], output)
		}
	case []string:
		*output = append(*output, Field{Name: prefix, Value: strings.Join(value, " ")})
	case []any:
		parts := make([]string, len(value))
		for index, item := range value {
			parts[index] = scalarWireString(item)
		}
		*output = append(*output, Field{Name: prefix, Value: strings.Join(parts, " ")})
	default:
		*output = append(*output, Field{Name: prefix, Value: value})
	}
}

func sanitizeField(field, value string, eventExempt bool) string {
	limit := normalFieldLimit
	if field == "timeline" || field == "summaries" {
		limit = largeFieldLimit
	}
	if len(value) > limit {
		return "<toolong>"
	}
	if strings.HasPrefix(value, "pk_test_") || strings.HasPrefix(value, "pk_live_") {
		return value
	}
	value = regexp.MustCompile(`(?i)(?:ek|pst|pss|key|sk|rk|sys|cpt|pt|ps|em|apk|ark)_(?:live|test)?_[A-Za-z0-9_+\/=.-]+`).ReplaceAllString(value, "$1_<sanitized>")
	prefix := strings.SplitN(field, "-", 2)[0]
	if eventExempt || globalExemptions[prefix] {
		return value
	}
	value = regexp.MustCompile(`(?i)((?:password|pass|pwd)[^=]*=)[^&]*`).ReplaceAllString(value, "$1<sanitized>")
	value = regexp.MustCompile(`(?i)[A-Za-z0-9][A-Za-z0-9._%+\-]{0,62}[A-Za-z0-9](?:@|%40|%2540)[A-Za-z0-9%\-]+(?:\.[A-Za-z0-9%\-]+)+`).ReplaceAllString(value, "<sanitized>")
	value = regexp.MustCompile(`(?:\d[\s+%\-().]*){10,}`).ReplaceAllString(value, "<sanitized>")
	return value
}

func scalarWireString(value any) string {
	switch value := value.(type) {
	case nil:
		return "null"
	case string:
		return value
	case bool:
		return strconv.FormatBool(value)
	case int:
		return strconv.Itoa(value)
	case int64:
		return strconv.FormatInt(value, 10)
	case float64:
		return strconv.FormatFloat(value, 'f', -1, 64)
	default:
		return fmt.Sprint(value)
	}
}
