package vm

import (
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
)

type EventBuild struct {
	Event      OrderedObject
	Valid      bool
	Violations []string
	Program    Program
	Dropped    bool
}

func BuildEvent(name string, session *Session) (EventBuild, error) {
	program, err := ProgramFor(session.Engine, name, stringValue(session.Wire["document_url"]))
	if err != nil {
		return EventBuild{}, err
	}
	if program.Producer == "document_start" {
		event, buildErr := buildDocumentStart(session)
		if buildErr != nil {
			return EventBuild{}, buildErr
		}
		return EventBuild{Event: event, Valid: true, Program: program}, nil
	}
	eventID, created, count := session.NextLoggerIdentity(program.Realm, program.Logger)
	if name != "schema_violation" && name != "logger.abnormal_event_volume" && !session.AdmitEvent(name, stringValue(session.Wire["element_id"]), created) {
		return EventBuild{Program: program, Dropped: true, Valid: true}, nil
	}
	event := OrderedObject{
		{Name: "event_name", Value: name},
		{Name: "client_id", Value: "stripe-js"},
		{Name: "created", Value: created},
		{Name: "batching_enabled", Value: program.Batching},
		{Name: "event_count", Value: strconv.Itoa(count)},
		{Name: "os", Value: session.Signals["os"]},
		{Name: "browserFamily", Value: session.Signals["browserFamily"]},
		{Name: "browser_version", Value: session.Signals["browser_version"]},
		{Name: "version", Value: session.Runtime.Runtime},
		{Name: "event_id", Value: eventID},
		{Name: "team_identifier", Value: program.Team[session.Engine]},
		{Name: "deploy_status", Value: "main"},
		{Name: "browserClassification", Value: session.Signals["browserClassification"]},
		{Name: "browser_classification_v2", Value: session.Signals["browser_classification_v2"]},
		{Name: "connection_rtt", Value: session.Signals["connection_rtt"]},
		{Name: "connection_downlink", Value: session.Signals["connection_downlink"]},
		{Name: "connection_effective_type", Value: session.Signals["connection_effective_type"]},
	}
	event = append(event, loggerBaseParams(session, program.Realm, program.Logger)...)
	payload, err := producerPayload(program.Producer, session)
	if err != nil {
		return EventBuild{}, err
	}
	for _, field := range payload {
		event = assignField(event, field.Name, field.Value)
	}
	validated := ValidateAndAbridgeWithCatalog(name, event, program.Validation, nil, session.Schemas)
	if len(validated.Issues) > 0 {
		session.RecordDiagnostic(Diagnostic{Name: "schema_violation", Payload: map[string]any{"violating_event_name": name, "issues": validated.Issues, "team_identifier": program.Team[session.Engine]}, Realm: program.Realm, Batching: program.Batching, Instance: program.Logger})
	}
	return EventBuild{Event: validated.Payload, Valid: len(validated.Issues) == 0, Violations: validated.Issues, Program: program}, nil
}

func BuildDiagnosticEvent(diagnostic Diagnostic, session *Session) (EventBuild, error) {
	program, err := ProgramFor(session.Engine, diagnostic.Name, stringValue(session.Wire["document_url"]))
	if err != nil {
		return EventBuild{}, err
	}
	eventID, created, count := session.NextLoggerIdentity(diagnostic.Realm, diagnostic.Instance)
	event := OrderedObject{{Name: "event_name", Value: diagnostic.Name}, {Name: "client_id", Value: "stripe-js"}, {Name: "created", Value: created}, {Name: "batching_enabled", Value: diagnostic.Batching}, {Name: "event_count", Value: count}, {Name: "event_id", Value: eventID}}
	for _, key := range jsOwnKeys(diagnostic.Payload) {
		event = append(event, Field{Name: key, Value: diagnostic.Payload[key]})
	}
	validated := ValidateAndAbridgeWithCatalog(diagnostic.Name, event, "only-report", nil, session.Schemas)
	program.Realm, program.Logger, program.Batching = diagnostic.Realm, diagnostic.Instance, diagnostic.Batching
	return EventBuild{Event: validated.Payload, Program: program, Valid: true}, nil
}

func buildDocumentStart(session *Session) (OrderedObject, error) {
	wire := session.Wire
	documentURL := stringValue(wire["document_url"])
	parsed, err := url.Parse(documentURL)
	if err != nil || parsed.Scheme == "" {
		return nil, errors.New("document_start_url_invalid")
	}
	route := "unknown"
	parts := strings.Split(strings.Trim(parsed.Path, "/"), "/")
	if len(parts) >= 2 && (parts[0] == "c" || parts[0] == "f" || parts[0] == "g") && parts[1] == "pay" {
		route = parts[0]
	}
	eventID, created, _ := session.NextLoggerIdentity("document", "document")
	checkoutID := stringValue(wire["checkout_id"])
	event := OrderedObject{{Name: "event_name", Value: "payment_pages.document_start"}, {Name: "client_id", Value: "stripe-js"}, {Name: "event_id", Value: eventID}, {Name: "created", Value: created}, {Name: "ui_mode", Value: firstNonEmpty(stringValue(wire["ui_mode"]), "hosted")}, {Name: "is_guacamole", Value: boolValue(wire["is_guacamole"])}, {Name: "session_id", Value: checkoutID}, {Name: "livemode", Value: !strings.HasPrefix(checkoutID, "cs_test_")}, {Name: "route", Value: route}, {Name: "guacamole_variant", Value: stringValue(wire["guacamole_variant"])}}
	if !strings.HasSuffix(parsed.Hostname(), ".stripe.com") {
		event = append(event, Field{Name: "batching_enabled", Value: false}, Field{Name: "claimed_parent_origin", Value: stringValue(wire["top_origin"])})
	}
	return compactFields(event), nil
}

func producerPayload(producer string, session *Session) (OrderedObject, error) {
	wire := session.Wire
	switch producer {
	case "empty", "document_start":
		return nil, nil
	case "link_init":
		return compactFields(OrderedObject{{Name: "browser_storage_strategies", Value: wire["browser_storage_strategies"]}}), nil
	case "controller_load":
		return OrderedObject{{Name: "frame_width", Value: session.Environment.ScreenWidth}, {Name: "controller_count", Value: 1}, {Name: "key_decodable", Value: true}, {Name: "has_link_auth", Value: false}}, nil
	case "funnel_completed":
		return OrderedObject{{Name: "funnel_event_elapsed_time", Value: intValue(wire["duration_ms"])}, {Name: "funnel_event", Value: firstNonEmpty(stringValue(wire["funnel_event"]), "payment_form")}}, nil
	case "cs_captcha_consume", "oaics_captcha_consume":
		token, err := session.ConsumeCaptcha()
		if err != nil {
			return nil, err
		}
		return compactFields(OrderedObject{{Name: "source", Value: session.CaptchaConsumeSource}, {Name: "token_present", Value: token != ""}, {Name: "site_key", Value: stringValue(wire["site_key"])}, {Name: "radar_session_id", Value: stringValue(wire["radar_session_id"])}}), nil
	case "cs_submit":
		return OrderedObject{{Name: "submit_mode", Value: firstNonEmpty(stringValue(wire["submit_mode"]), "submit")}, {Name: "payment_method_type", Value: stringValue(wire["payment_method"])}}, nil
	case "cs_confirm_success":
		// Preserve actual booleans rather than replacing observed true values
		// with a default.
		return compactFields(OrderedObject{
			{Name: "livemode", Value: boolValue(wire["confirm_livemode"])}, {Name: "id", Value: stringValue(wire["confirm_id"])},
			{Name: "currency", Value: strings.ToLower(stringValue(wire["confirm_currency"]))}, {Name: "payment_method_type", Value: stringValue(wire["payment_method"])},
			{Name: "submit_mode", Value: firstNonEmpty(stringValue(wire["submit_mode"]), "submit")},
			{Name: "used_default_payment_method", Value: boolValue(wire["used_default_payment_method"])},
			{Name: "stripe_pass", Value: stringValue(wire["stripe_pass"])}, {Name: "wallet_location", Value: stringValue(wire["wallet_location"])},
		}), nil
	case "cs_poll_success", "cs_retrieve_success":
		return compactFields(OrderedObject{{Name: "state", Value: firstNonEmpty(stringValue(wire["result_code"]), "active")}, {Name: "payment_intent_id", Value: stringValue(wire["retrieve_payment_intent_id"])}, {Name: "country_code", Value: stringValue(wire["retrieve_country_code"])}}), nil
	case "cs_update_request":
		return compactFields(OrderedObject{{Name: "promotion_code", Value: stringValue(wire["promotion_code"])}, {Name: "update_type", Value: firstNonEmpty(stringValue(wire["update_type"]), "tax_region")}, {Name: "fee_coverage_opted_in", Value: boolValue(wire["fee_coverage_opted_in"])}}), nil
	case "cs_payment_method_success":
		return OrderedObject{{Name: "payment_method_type", Value: stringValue(wire["payment_method"])}}, nil
	case "cs_submit_confirmed":
		return compactFields(OrderedObject{{Name: "payment_intent_id", Value: stringValue(wire["confirmed_payment_intent_id"])}, {Name: "should_create_purchase_protection", Value: boolValue(wire["should_create_purchase_protection"])}}), nil
	case "cs_experiments":
		elements, _ := wire["elements_context"].(map[string]any)
		assignments, _ := elements["experiment_assignments"].(map[string]string)
		payload := OrderedObject{}
		for _, name := range sortedStringMapKeys(assignments) {
			payload = append(payload, Field{Name: "experiments-" + name, Value: assignments[name]})
		}
		return payload, nil
	case "cs_object_error":
		return projectTypedError(wire, true), nil
	case "elements_create":
		options := wire["element_options"]
		if options == nil {
			options = map[string]any{"layout": map[string]any{"maxColumns": 1, "maxRows": 0, "overflow": "auto"}, "wallets": map[string]any{"applePay": "auto", "googlePay": "auto", "link": "auto", "amazonPay": "auto", "paypal": "auto", "klarna": "auto", "naverPay": "auto", "kakaoPay": "auto"}, "buttonHeight": 44, "componentName": "payment", "groupId": stringValue(wire["elements_session_id"])}
		}
		return OrderedObject{{Name: "options", Value: options}, {Name: "element", Value: "payment"}, {Name: "element_id", Value: session.ElementID}}, nil
	case "elements_group":
		options := wire["elements_options"]
		if options == nil {
			options = map[string]any{"mode": "subscription", "amount": stringValue(wire["amount_minor"]), "paymentMethodTypes": []string{stringValue(wire["payment_method"])}, "currency": strings.ToLower(stringValue(wire["currency"])), "appearance": map[string]any{"variables": map[string]any{}}}
		}
		return OrderedObject{{Name: "options", Value: options}, {Name: "stripeJsOptions", Value: map[string]any{"developerTools": map[string]any{"assistant": map[string]any{"enabled": false}}}}}, nil
	case "elements_mount":
		return OrderedObject{{Name: "element", Value: firstNonEmpty(stringValue(wire["element_type"]), "payment")}, {Name: "element_id", Value: session.ElementID}, {Name: "is_mounted_in_iframe", Value: true}, {Name: "can_access_top", Value: false}, {Name: "iframe_nesting_depth", Value: 1}, {Name: "has_srcdoc_ancestor", Value: false}}, nil
	case "elements_session_success":
		elements, _ := wire["elements_context"].(map[string]any)
		return compactFields(OrderedObject{{Name: "object_id", Value: firstNonEmpty(stringValue(elements["object_id"]), stringValue(elements["session_id"]))}, {Name: "object_kind", Value: firstNonEmpty(stringValue(elements["object_kind"]), "elements_session")}, {Name: "object_type", Value: stringValue(elements["object_type"])}, {Name: "object_livemode", Value: boolValue(elements["object_livemode"])}, {Name: "experiments", Value: elements["experiment_assignments"]}}), nil
	case "elements_ready":
		elements, _ := wire["elements_context"].(map[string]any)
		return compactFields(OrderedObject{{Name: "frame_width", Value: session.Environment.ScreenWidth}, {Name: "elements_group_id", Value: stringValue(wire["elements_session_id"])}, {Name: "ordered_payment_method_types_and_wallets", Value: elements["ordered_payment_method_types_and_wallets"]}, {Name: "element", Value: firstNonEmpty(stringValue(wire["element_type"]), "payment")}, {Name: "element_id", Value: session.ElementID}}), nil
	case "ct_action":
		return OrderedObject{{Name: "auto_logged", Value: true}}, nil
	case "ct_success":
		return compactFields(OrderedObject{{Name: "object_id", Value: stringValue(wire["confirmation_token_id"])}, {Name: "object_kind", Value: "confirmation_token"}, {Name: "object_type", Value: firstNonEmpty(stringValue(wire["confirmation_token_type"]), "undefined")}, {Name: "object_livemode", Value: strings.HasPrefix(stringValue(wire["publishable_key"]), "pk_live_")}, {Name: "payment_method_type", Value: stringValue(wire["payment_method"])}, {Name: "returnUrlProvided", Value: true}, {Name: "elementsModeOrIntentType", Value: "subscription"}, {Name: "layout", Value: "tabs"}, {Name: "paymentMethodCountBucket", Value: 1}, {Name: "element", Value: "payment"}, {Name: "usesLink", Value: false}, {Name: "hasValidMids", Value: session.BusinessIdentifiers.Valid()}, {Name: "isSavedPaymentMethod", Value: false}}), nil
	case "action_auto_logged":
		return OrderedObject{{Name: "auto_logged", Value: true}}, nil
	case "intent_success":
		return compactFields(OrderedObject{{Name: "object_id", Value: stringValue(wire["intent_id"])}, {Name: "object_kind", Value: stringValue(wire["intent_object_kind"])}, {Name: "object_type", Value: firstNonEmpty(stringValue(wire["intent_object_type"]), "undefined")}, {Name: "object_livemode", Value: boolValue(wire["intent_object_livemode"])}, {Name: "payment_method_type", Value: stringValue(wire["payment_method"])}, {Name: "status", Value: stringValue(wire["result_code"])}}), nil
	case "intent_error":
		return projectTypedError(wire, false), nil
	case "next_action":
		return OrderedObject{{Name: "nextActionType", Value: stringValue(wire["next_action_type"])}, {Name: "renderNextActionUxIfApplicable", Value: boolValue(wire["render_next_action_ux"])}}, nil
	case "confirmation_timings":
		pre := 1 + session.Entropy.Intn(120)
		api := 25 + session.Entropy.Intn(876)
		post := 1 + session.Entropy.Intn(120)
		next := 1 + session.Entropy.Intn(250)
		return OrderedObject{{Name: "total_duration", Value: pre + api + post + next}, {Name: "pre_api_duration", Value: pre}, {Name: "api_duration", Value: api}, {Name: "post_api_duration", Value: post}, {Name: "next_action_duration", Value: next}, {Name: "intent_type", Value: firstNonEmpty(stringValue(wire["intent_type"]), "payment_intent")}, {Name: "element", Value: "payment"}, {Name: "payment_method_type", Value: stringValue(wire["payment_method"])}, {Name: "next_action_category", Value: "redirect"}, {Name: "next_action_type", Value: stringValue(wire["next_action_type"])}, {Name: "result", Value: stringValue(wire["result_code"])}, {Name: "handle_actions", Value: true}}, nil
	case "rum":
		observation, _ := wire["rum"].(map[string]any)
		return rumPayload(session, observation)
	case "schema_violation", "abnormal_volume":
		return OrderedObject{{Name: "diagnostic", Value: wire["diagnostic"]}}, nil
	default:
		return nil, fmt.Errorf("producer_unknown:%s", producer)
	}
}

func rumPayload(session *Session, observation map[string]any) (OrderedObject, error) {
	for _, field := range []string{"method", "url", "status", "start_ms", "end_ms", "timing"} {
		if _, ok := observation[field]; !ok {
			return nil, fmt.Errorf("rum_observation_missing:%s", field)
		}
	}
	tokenType := "unknown"
	parameters, _ := observation["request_parameters"].(map[string]any)
	for _, candidate := range []string{"card", "bank_account", "pii", "apple_pay"} {
		if _, ok := parameters[candidate]; ok {
			tokenType = candidate
			break
		}
	}
	payload := compactFields(OrderedObject{
		{Name: "requestId", Value: stringValue(observation["request_id"])}, {Name: "tokenType", Value: tokenType},
		{Name: "url", Value: stringValue(observation["url"])}, {Name: "status", Value: observation["status"]},
		{Name: "start", Value: observation["start_ms"]}, {Name: "end", Value: observation["end_ms"]},
	})
	timing, _ := observation["timing"].(map[string]any)
	hasDuration := false
	for _, field := range []string{"startTime", "duration", "redirectStart", "redirectEnd", "fetchStart", "domainLookupStart", "domainLookupEnd", "connectStart", "connectEnd", "secureConnectionStart", "requestStart", "responseStart", "responseEnd"} {
		if value, ok := timing[field]; ok {
			payload = append(payload, Field{Name: "resourceTiming[" + field + "]", Value: value})
			if field == "duration" {
				hasDuration = true
			}
		}
	}
	if !hasDuration {
		payload = append(payload, Field{Name: "resourceTiming[errorMsg]", Value: "No resource timing entries found"})
	}
	payload = append(payload, Field{Name: "version", Value: 3}, Field{Name: "paymentUserAgent", Value: "stripe.js/" + session.Runtime.Runtime + "; stripe-js-v3/" + session.Runtime.Runtime})
	return payload, nil
}

func projectTypedError(wire map[string]any, cs bool) OrderedObject {
	typed, _ := wire["typed_error"].(map[string]any)
	code := stringValue(typed["code"])
	value := OrderedObject{}
	if typ := stringValue(typed["type"]); typ != "" {
		value = append(value, Field{Name: "error_type", Value: typ})
	}
	if code != "" {
		value = append(value, Field{Name: "error_code", Value: code})
	}
	if cs && code == "" {
		if message := stringValue(typed["message"]); message != "" {
			value = append(value, Field{Name: "error_message", Value: message})
		}
	}
	return value
}

func validateEvent(name string, event OrderedObject) []string {
	required := []string{"event_name", "event_id", "created", "client_id"}
	fields := map[string]any{}
	for _, field := range event {
		fields[field.Name] = field.Value
	}
	violations := []string{}
	for _, field := range required {
		if stringValue(fields[field]) == "" {
			violations = append(violations, field+":required")
		}
	}
	for _, field := range eventSpecificRequired[name] {
		if stringValue(fields[field]) == "" {
			violations = append(violations, field+":required")
		}
	}
	return violations
}

var eventSpecificRequired = map[string][]string{
	"elements.create_confirmation_token.success":          {"object_id"},
	"elements.confirm_payment_intent.success":             {"object_id"},
	"elements.handle_next_action.payment.try_next_action": {"nextActionType"},
}

func boolValue(value any) bool {
	result, ok := value.(bool)
	return ok && result
}

func intValue(value any) int64 {
	switch value := value.(type) {
	case int:
		return int64(value)
	case int64:
		return value
	case float64:
		return int64(value)
	default:
		return 0
	}
}

func sortedStringMapKeys(values map[string]string) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func RequireValid(build EventBuild) error {
	if !build.Valid {
		return errors.New("event_schema_invalid")
	}
	return nil
}
