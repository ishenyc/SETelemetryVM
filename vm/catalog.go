package vm

import (
	"errors"
	"net/url"
	"sort"
	"strings"
)

type Program struct {
	Name       string
	Engines    []Engine
	Logger     string
	Realm      string
	Batching   bool
	Team       map[Engine]string
	Validation string
	Priority   string
	Producer   string
}

func (p Program) Supports(engine Engine) bool {
	for _, value := range p.Engines {
		if value == engine {
			return true
		}
	}
	return false
}

func ProgramFor(engine Engine, name, documentURL string) (Program, error) {
	program, ok := eventPrograms[name]
	if !ok || !program.Supports(engine) {
		return Program{}, errors.New("event_program_unknown")
	}
	if engine == EngineCS && program.Realm == "checkout" && program.Logger != "document" {
		parsed, _ := url.Parse(documentURL)
		program.Batching = strings.HasSuffix(parsed.Hostname(), ".stripe.com")
	}
	if name == "rum.stripejs" && engine == EngineCS {
		parsed, _ := url.Parse(documentURL)
		program.Realm = "checkout"
		program.Logger = "checkout"
		program.Batching = strings.HasSuffix(parsed.Hostname(), ".stripe.com")
	}
	if name == "rum.stripejs" && engine == EngineOAICS {
		program.Realm = "controller"
		program.Logger = "rum"
		program.Batching = true
	}
	return program, nil
}

func EventNames(engine Engine) []string {
	names := make([]string, 0, len(eventPrograms))
	for name, program := range eventPrograms {
		if program.Supports(engine) {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}

func ProgramsForSignal(engine Engine, signal string) ([]string, error) {
	names, ok := sourceSignals[engine][signal]
	if !ok || len(names) == 0 {
		return nil, errors.New("source_signal_unknown")
	}
	return append([]string(nil), names...), nil
}

func PhaseOrder(engine Engine) []string {
	if engine == EngineCS {
		return []string{"pre_init", "pre_confirm", "post_confirm", "post_approval"}
	}
	return []string{"pre_material", "post_material", "post_approval", "post_intent"}
}

func DeviceSequence(engine Engine) []string {
	if engine == EngineCS {
		return []string{"fingerprint_v1", "fingerprint_v2", "mouse_timings_10_v2", "mouse_timings_10"}
	}
	return []string{"fingerprint_v1", "fingerprint_v2", "mouse_timings_10_v2", "mouse_timings_10"}
}

func controller(engines []Engine, producer, priority string, teams map[Engine]string, validation string) Program {
	if priority == "" {
		priority = "normal"
	}
	if validation == "" {
		validation = "redact"
	}
	return Program{Engines: engines, Logger: "controller", Realm: "controller", Batching: true, Team: teams, Validation: validation, Priority: priority, Producer: producer}
}

func checkout(producer, team, validation string) Program {
	if team == "" {
		team = "t_2"
	}
	if validation == "" {
		validation = "redact"
	}
	return Program{Engines: []Engine{EngineCS}, Logger: "checkout", Realm: "checkout", Team: map[Engine]string{EngineCS: team}, Validation: validation, Priority: "normal", Producer: producer}
}

var eventPrograms = func() map[string]Program {
	both := []Engine{EngineCS, EngineOAICS}
	cs := []Engine{EngineCS}
	oa := []Engine{EngineOAICS}
	t0 := map[Engine]string{EngineCS: "t_0", EngineOAICS: "t_0"}
	t5 := map[Engine]string{EngineCS: "t_5", EngineOAICS: "t_5"}
	programs := map[string]Program{
		"payment_pages.document_start":                                {Engines: cs, Logger: "document", Realm: "checkout", Team: map[Engine]string{}, Priority: "normal", Producer: "document_start"},
		"payment_pages.link.init":                                     {Engines: cs, Logger: "link", Realm: "checkout", Team: map[Engine]string{EngineCS: "t_6"}, Validation: "only-report", Priority: "normal", Producer: "link_init"},
		"payment_pages.funnel.completed":                              checkout("funnel_completed", "t_8", ""),
		"payment_pages.submit_button.enabled":                         checkout("empty", "t_8", ""),
		"payment_pages.captcha.passive.consume_token":                 checkout("cs_captcha_consume", "t_5", "only-report"),
		"payment_pages.submit_payment":                                checkout("cs_submit", "", ""),
		"payment_pages.confirm_payment_page.success":                  checkout("cs_confirm_success", "", ""),
		"payment_pages.poll_payment_page":                             checkout("empty", "", ""),
		"payment_pages.poll_payment_page.success":                     checkout("cs_poll_success", "", ""),
		"payment_pages.retrieve_payment_page":                         checkout("empty", "", ""),
		"payment_pages.retrieve_payment_page.success":                 checkout("cs_retrieve_success", "", ""),
		"payment_pages.retrieve_payment_page.error":                   checkout("cs_object_error", "", ""),
		"payment_pages.update_payment_page":                           checkout("cs_update_request", "", ""),
		"payment_pages.update_payment_page.success":                   checkout("empty", "", ""),
		"payment_pages.update_payment_page.error":                     checkout("cs_object_error", "", ""),
		"payment_pages.create_payment_method.success":                 checkout("cs_payment_method_success", "", ""),
		"payment_pages.create_payment_method.error":                   checkout("cs_object_error", "", ""),
		"payment_pages.submit_payment.confirmed":                      checkout("cs_submit_confirmed", "", ""),
		"payment_pages.payment_page_experiment_assignments_retrieved": checkout("cs_experiments", "t_8", ""),
		"elements.controller.load":                                    controller(both, "controller_load", "", t0, ""),
		"elements.create":                                             controller(both, "elements_create", "", map[Engine]string{EngineCS: "t_0", EngineOAICS: "t_5"}, ""),
		"elements.elements":                                           controller(both, "elements_group", "", t0, ""),
		"elements.mount":                                              controller(both, "elements_mount", "", map[Engine]string{EngineCS: "t_0", EngineOAICS: "t_5"}, ""),
		"elements.retrieve_elements_session.success":                  controller(both, "elements_session_success", "", t0, ""),
		"elements.event.ready":                                        controller(both, "elements_ready", "", t5, ""),
		"elements.create_confirmation_token_with_elements":            controller(oa, "ct_action", "", t0, ""),
		"elements.create_confirmation_token.success":                  controller(oa, "ct_success", "high", t0, ""),
		"elements.get_element_confirming_payment":                     controller(oa, "action_auto_logged", "", t0, ""),
		"elements.validate_elements":                                  controller(oa, "action_auto_logged", "", t0, ""),
		"elements.confirm_payment_intent":                             controller(oa, "action_auto_logged", "", t5, ""),
		"elements.confirm_payment_intent.success":                     controller(oa, "intent_success", "high", t0, ""),
		"elements.confirm_payment_intent.server_error":                controller(oa, "intent_error", "high", t0, ""),
		"elements.handle_next_action.payment.try_next_action":         controller(oa, "next_action", "", t5, ""),
		"elements.captcha.passive.consume_token":                      controller(oa, "oaics_captcha_consume", "", t5, "only-report"),
		"elements.confirmation_timings":                               controller(oa, "confirmation_timings", "", t5, ""),
		"rum.stripejs":                                                controller(both, "rum", "", map[Engine]string{EngineCS: "t_7", EngineOAICS: "t_7"}, ""),
		"schema_violation":                                            controller(both, "schema_violation", "normal", map[Engine]string{EngineCS: "t_7", EngineOAICS: "t_7"}, ""),
		"logger.abnormal_event_volume":                                controller(both, "abnormal_volume", "high", map[Engine]string{EngineCS: "t_7", EngineOAICS: "t_7"}, ""),
	}
	for name, program := range programs {
		program.Name = name
		programs[name] = program
	}
	return programs
}()

var sourceSignals = map[Engine]map[string][]string{
	EngineCS: {
		"document_ready":           {"payment_pages.document_start", "payment_pages.link.init"},
		"controller_load":          {"elements.controller.load"},
		"elements_group_create":    {"elements.elements"},
		"elements_session_success": {"elements.retrieve_elements_session.success"},
		"element_create":           {"elements.create"},
		"element_mount":            {"elements.mount"},
		"element_ready":            {"elements.event.ready"},
		"checkout_form_completed":  {"payment_pages.funnel.completed", "payment_pages.submit_button.enabled"},
		"captcha_consume":          {"payment_pages.captcha.passive.consume_token"},
		"submit_payment":           {"payment_pages.submit_payment"},
		"confirm_success":          {"payment_pages.confirm_payment_page.success"},
		"poll_request":             {"payment_pages.poll_payment_page"},
		"poll_success":             {"payment_pages.poll_payment_page.success"},
		"retrieve_request":         {"payment_pages.retrieve_payment_page"},
		"retrieve_success":         {"payment_pages.retrieve_payment_page.success"},
		"retrieve_error":           {"payment_pages.retrieve_payment_page.error"},
		"update_request":           {"payment_pages.update_payment_page"},
		"update_success":           {"payment_pages.update_payment_page.success"},
		"update_error":             {"payment_pages.update_payment_page.error"},
		"payment_method_success":   {"payment_pages.create_payment_method.success"},
		"payment_method_error":     {"payment_pages.create_payment_method.error"},
		"submit_confirmed":         {"payment_pages.submit_payment.confirmed"},
		"experiments_retrieved":    {"payment_pages.payment_page_experiment_assignments_retrieved"},
	},
	EngineOAICS: {
		"controller_load":          {"elements.controller.load"},
		"elements_group_create":    {"elements.elements"},
		"elements_session_success": {"elements.retrieve_elements_session.success"},
		"element_create":           {"elements.create"},
		"element_mount":            {"elements.mount"},
		"element_ready":            {"elements.event.ready"},
		"ct_action":                {"elements.create_confirmation_token_with_elements"},
		"ct_success":               {"elements.create_confirmation_token.success"},
		"get_element_confirming":   {"elements.get_element_confirming_payment"},
		"validate_elements":        {"elements.validate_elements"},
		"confirm_intent":           {"elements.confirm_payment_intent"},
		"confirm_intent_success":   {"elements.confirm_payment_intent.success"},
		"confirm_intent_error":     {"elements.confirm_payment_intent.server_error"},
		"next_action":              {"elements.confirmation_timings", "elements.handle_next_action.payment.try_next_action"},
		"captcha_consume":          {"elements.captcha.passive.consume_token"},
	},
}
