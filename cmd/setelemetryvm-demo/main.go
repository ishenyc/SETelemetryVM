package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/ishenyc/setelemetryvm/vm"
)

func main() {
	engineFlag := flag.String("engine", "cs", "cs or oaics")
	flag.Parse()
	engine := vm.Engine(*engineFlag)
	if !engine.Valid() {
		fmt.Fprintln(os.Stderr, "invalid engine")
		os.Exit(2)
	}
	port := &vm.OfflinePort{}
	provider, err := vm.NewProvider(vm.Config{Seed: []byte("local-debug-seed-32-bytes-long!!"), Network: port, Captcha: vm.StaticCaptchaPort{Token: "local-debug-token"}})
	must(err)
	input := fixtureInput(engine)
	if engine == vm.EngineCS {
		runPhase(provider, input, "pre_init")
		for _, signal := range []string{"document_ready", "controller_load", "elements_group_create", "elements_session_success", "element_create", "element_mount", "element_ready"} {
			runSignal(provider, input, signal)
		}
		runPhase(provider, input, "pre_confirm")
		for _, signal := range []string{"checkout_form_completed", "captcha_consume", "stripe_api_call", "submit_payment"} {
			runSignal(provider, input, signal)
		}
		runPhase(provider, input, "post_confirm")
		for _, signal := range []string{"confirm_success", "poll_request", "poll_success"} {
			runSignal(provider, input, signal)
		}
		runPhase(provider, input, "post_approval")
	} else {
		runPhase(provider, input, "pre_material")
		for _, signal := range []string{"controller_load", "elements_group_create", "elements_session_success", "element_create", "element_mount", "element_ready", "captcha_consume", "stripe_api_call"} {
			runSignal(provider, input, signal)
		}
		_, err := provider.OperationSnapshot(input, "create_confirmation_token")
		must(err)
		runPhase(provider, input, "post_material")
		for _, signal := range []string{"ct_action", "ct_success"} {
			runSignal(provider, input, signal)
		}
		runPhase(provider, input, "post_approval")
		for _, signal := range []string{"get_element_confirming", "validate_elements", "confirm_intent", "confirm_intent_success"} {
			runSignal(provider, input, signal)
		}
		runPhase(provider, input, "post_intent")
		runSignal(provider, input, "next_action")
	}
	requests := port.Snapshot()
	redacted := make([]map[string]any, 0, len(requests))
	for _, request := range requests {
		redacted = append(redacted, map[string]any{"kind": request.Kind, "surface": request.Surface, "step": request.Step, "url": request.URL, "body_bytes": len(request.Body), "transport_mode": request.TransportMode})
	}
	encoded, _ := json.MarshalIndent(map[string]any{"engine": engine, "network": "offline", "requests": redacted}, "", "  ")
	fmt.Println(string(encoded))
}

func runPhase(provider *vm.Provider, input vm.Input, phase string) {
	result, err := provider.Phase(context.Background(), input, phase)
	must(err)
	fmt.Printf("phase=%s status=%s scheduled=%d settled=%d\n", phase, result.Status, result.Scheduled, result.Accepted)
}

func runSignal(provider *vm.Provider, input vm.Input, signal string) {
	result, err := provider.SourceSignal(context.Background(), input, signal)
	must(err)
	fmt.Printf("signal=%s status=%s scheduled=%d settled=%d\n", signal, result.Status, result.Scheduled, result.Accepted)
}

func fixtureInput(engine vm.Engine) vm.Input {
	return vm.Input{
		InvocationID: "demo-invocation", Engine: engine, Mode: vm.ModeRequired, CanaryPct: 100,
		StartedAt: time.Unix(1_800_000_000, 0).UTC(), Policy: vm.AttemptPolicy{TelemetryMaximumInflight: 8},
		Environment: vm.Environment{BrowserFamily: "chromium142", UserAgent: "SETelemetryVM local debug", AcceptLanguage: "en-US,en;q=0.9", Language: "en-US", Languages: []string{"en-US", "en"}, Platform: "MacIntel", PluginSurface: "PDF Viewer", ScreenWidth: 1728, ScreenHeight: 1117, ScreenAvailWidth: 1728, ScreenAvailHeight: 1079, ScreenColorDepth: 24, DevicePixelRatio: 2, HardwareConcurrency: 10, DeviceMemory: 8, Timezone: "America/New_York", TimezoneOffsetMinute: 300, CookieEnabled: true, MaxTouchPoints: 0, ProfileDigest: "demo-profile-sha256"},
		Wire:        map[string]any{"publishable_key": "pk_test_redacted", "checkout_id": "checkout_redacted", "document_url": "https://checkout.stripe.com/c/pay/redacted", "site_key": "site_redacted", "elements_session_id": "elements_redacted", "elements_config_id": "config_redacted", "payment_method": "upi", "currency": "inr", "payment_status": "requires_payment_method", "confirmation_token_id": "ctoken_redacted", "confirmation_token_type": "payment_method", "intent_id": "pi_redacted", "next_action_type": "redirect_to_url", "result_code": "local_debug"},
	}
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
