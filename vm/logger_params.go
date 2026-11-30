package vm

import (
	"net/url"
	"strings"
)

func loggerBaseParams(session *Session, realm, instance string) OrderedObject {
	wire := session.Wire
	publishableKey := stringValue(wire["publishable_key"])
	keyMode := "test"
	if strings.HasPrefix(publishableKey, "pk_live_") {
		keyMode = "live"
	}
	switch {
	case instance == "link":
		return compactFields(OrderedObject{
			{Name: "link_api_client", Value: true}, {Name: "publishable_key", Value: publishableKey}, {Name: "key", Value: publishableKey},
			{Name: "request_surface", Value: "checkout"}, {Name: "stripe_account", Value: stringValue(wire["stripe_account"])},
			{Name: "livemode", Value: keyMode == "live"}, {Name: "routing", Value: firstNonEmpty(stringValue(wire["link_routing"]), "root")},
			{Name: "session_id", Value: stringValue(wire["checkout_id"])}, {Name: "stripe_js_id", Value: stringValue(wire["stripe_js_id"])},
			{Name: "element", Value: stringValue(wire["link_element"])}, {Name: "is_guacamole", Value: false},
		})
	case realm == "checkout":
		host := ""
		if parsed, err := url.Parse(stringValue(wire["document_url"])); err == nil {
			host = parsed.Hostname()
		}
		methods := []string{stringValue(wire["payment_method"])}
		if elements, ok := wire["elements_context"].(map[string]any); ok {
			if projected := stringSlice(elements["ordered_payment_method_types_and_wallets"]); len(projected) > 0 {
				methods = projected
			}
		}
		return compactFields(OrderedObject{
			{Name: "customer_country_code", Value: stringValue(wire["country"])}, {Name: "eid", Value: stringValue(wire["eid"])},
			{Name: "is_webview", Value: false}, {Name: "key", Value: publishableKey}, {Name: "livemode", Value: keyMode == "live"},
			{Name: "key_mode", Value: keyMode}, {Name: "logger_id", Value: session.CheckoutLoggerID}, {Name: "mobile", Value: false},
			{Name: "is_single_column_ui", Value: true}, {Name: "mode", Value: firstNonEmpty(stringValue(wire["mode"]), "subscription")},
			{Name: "navigator_language", Value: session.Environment.Language}, {Name: "is_guacamole", Value: boolValue(wire["is_guacamole"])},
			{Name: "is_on_custom_domain", Value: host != "" && !strings.HasSuffix(host, ".stripe.com")},
			{Name: "payment_method_types", Value: methods}, {Name: "returned_from_redirect", Value: boolValue(wire["returned_from_redirect"])},
			{Name: "session_id", Value: stringValue(wire["checkout_id"])}, {Name: "ui_mode", Value: firstNonEmpty(stringValue(wire["ui_mode"]), "hosted")},
			{Name: "from_server", Value: true}, {Name: "prefix", Value: "payment_pages."}, {Name: "load_timestamp", Value: session.StartedAt.UnixMilli()},
			{Name: "browser_timezone", Value: session.Environment.Timezone}, {Name: "hostname", Value: host},
		})
	default:
		wrapper := "unknown"
		value := compactFields(OrderedObject{
			{Name: "key", Value: publishableKey}, {Name: "key_mode", Value: keyMode}, {Name: "exclude_from_detectors", Value: false},
			{Name: "referrer", Value: stringValue(wire["document_referrer"])}, {Name: "betas", Value: ""},
			{Name: "stripe_js_id", Value: stringValue(wire["stripe_js_id"])}, {Name: "stripe_obj_id", Value: firstNonEmpty(stringValue(wire["stripe_obj_id"]), session.SessionID)},
			{Name: "controller_load_time", Value: session.ControllerLoadTime}, {Name: "stripe_js_release_train", Value: "basil"},
			{Name: "wrapper", Value: wrapper}, {Name: "es_module", Value: true}, {Name: "browser_timezone", Value: session.Environment.Timezone},
			{Name: "embedded_in_mobile_sdk", Value: false}, {Name: "elements_init_source", Value: "stripe.elements"},
		})
		if session.Engine == EngineOAICS {
			value = assignField(value, "wrapper", "react-stripe-js")
			value = append(value, Field{Name: "wrapper_version", Value: "3.11.0"}, Field{Name: "es_module_version", Value: "7.10.0"}, Field{Name: "is_lse", Value: true}, Field{Name: "default_integration", Value: true}, Field{Name: "link_passthrough_mode_enabled", Value: false})
		} else {
			value = append(value, Field{Name: "ui_mode", Value: "custom"}, Field{Name: "is_guacamole", Value: false}, Field{Name: "checkout_session_id", Value: stringValue(wire["checkout_id"])})
		}
		return value
	}
}

func assignField(input OrderedObject, name string, value any) OrderedObject {
	for index := range input {
		if input[index].Name == name {
			input[index].Value = value
			return input
		}
	}
	return append(input, Field{Name: name, Value: value})
}

func compactFields(input OrderedObject) OrderedObject {
	result := make(OrderedObject, 0, len(input))
	for _, field := range input {
		if field.Value == nil || (stringValue(field.Value) == "" && field.Value != false) {
			continue
		}
		result = append(result, field)
	}
	return result
}
