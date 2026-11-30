package vm

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
	"sync"
)

// Config contains the only process-wide dependencies of the VM. The package
// intentionally has no default HTTP client: callers must supply a NetworkPort.
type Config struct {
	Seed    []byte
	Network NetworkPort
	Captcha CaptchaPort
	Loader  *Loader
}

// Provider owns invocation-scoped sessions. A session is never shared between
// engines, and no result from telemetry authorizes a payment mutation.
type Provider struct {
	mu       sync.Mutex
	config   Config
	factory  *RequestFactory
	sessions map[string]*Session
}

func NewProvider(config Config) (*Provider, error) {
	if len(config.Seed) < 16 {
		return nil, errors.New("provider_seed_invalid")
	}
	if config.Loader == nil {
		config.Loader = NewEmbeddedLoader()
	}
	return &Provider{config: config, factory: NewRequestFactory(), sessions: map[string]*Session{}}, nil
}

func (p *Provider) Capability() (map[string]any, error) {
	bundle, err := p.config.Loader.Load()
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"schema": "se-telemetry-vm-capability.v1", "runtime": bundle.Runtime.Runtime,
		"runtime_binding": "generic_model_bundle", "javascript_build_pinned": false,
		"engines": []string{"cs", "oaics"}, "event_program_count": len(eventPrograms),
		"engine_event_binding_count": len(EventNames(EngineCS)) + len(EventNames(EngineOAICS)),
		"surfaces":                   []string{"/0", "/b", "/6"}, "network_client_included": false,
		"host_network_port_required": true, "business_mutation_authority": false,
		"activity_catalog_sha256": bundle.Activities.Digest(), "device_surface_catalog_sha256": bundle.DeviceSurfaces.Digest(), "event_schema_catalog_sha256": bundle.Schemas.Digest(),
		"remote_acceptance_proven": false,
	}, nil
}

func (p *Provider) BindElementsContext(input Input, response map[string]any) (map[string]any, error) {
	context, err := ProjectElementsContext(response)
	if err != nil {
		return nil, err
	}
	session, err := p.session(input)
	if err != nil {
		return nil, err
	}
	if err := session.MergeWire(map[string]any{
		"elements_context":           context,
		"elements_session_id":        context["session_id"],
		"elements_config_id":         context["config_id"],
		"browser_storage_strategies": context["browser_storage_strategies"],
		"site_key":                   context["passive_captcha_site_key"],
		"captcha_rqdata":             context["passive_captcha_rqdata"],
	}); err != nil {
		return nil, err
	}
	session.ConfigureCaptcha(stringValue(context["passive_captcha_site_key"]), stringValue(context["passive_captcha_rqdata"]))
	return context, nil
}

// Phase advances only the high-level lifecycle and bootstrap trigger. Browser
// events are emitted exclusively by SourceSignal; entering a phase never
// fabricates user or Stripe.js actions.
func (p *Provider) Phase(ctx context.Context, input Input, phase string) (Result, error) {
	if err := input.Validate(); err != nil {
		return Result{}, &Failure{Code: "input_invalid", Cause: err}
	}
	if !selected(input) {
		return Result{Status: StatusDisabled, Reason: "mode_not_selected"}, nil
	}
	order := PhaseOrder(input.Engine)
	position := -1
	for index, candidate := range order {
		if candidate == phase {
			position = index
			break
		}
	}
	if position < 0 {
		return Result{}, &Failure{Code: "phase_unknown"}
	}
	session, err := p.session(input)
	if err != nil {
		return p.fail(input, nil, "runtime_unavailable", err)
	}
	for _, prior := range order[:position] {
		if !session.Completed("phase:" + prior) {
			return p.fail(input, session, "prior_phase_not_ready:"+prior, nil)
		}
	}
	phaseDigest := canonicalDigest(session.Wire)
	if session.Completed("phase:" + phase) {
		if session.PhaseDigest(phase) != phaseDigest {
			return p.fail(input, session, "phase_input_drift", nil)
		}
		return p.result(session, StatusReady, phase+":already_completed", 0, 0), nil
	}
	if position == 0 && !session.Completed("device:fingerprint_v1") {
		request, buildErr := BuildDeviceRequest(session, "fingerprint_v1")
		if buildErr != nil {
			return p.fail(input, session, "device_request_invalid", buildErr)
		}
		result, dispatchErr := p.dispatch(ctx, input, session, "phase:"+phase, []Request{request})
		if dispatchErr != nil {
			return result, dispatchErr
		}
		session.CompletePhase(phase, phaseDigest)
		return result, nil
	}
	session.CompletePhase(phase, phaseDigest)
	return p.result(session, StatusReady, phase+":ready", 0, 0), nil
}

// SourceSignal translates an observed source action into device and Radar
// requests. It does not invent business actions and it never retries them.
func (p *Provider) SourceSignal(ctx context.Context, input Input, signal string) (Result, error) {
	if err := input.Validate(); err != nil {
		return Result{}, &Failure{Code: "input_invalid", Cause: err}
	}
	if !selected(input) {
		return Result{Status: StatusDisabled, Reason: "mode_not_selected"}, nil
	}
	session, err := p.session(input)
	if err != nil {
		return p.fail(input, nil, "runtime_unavailable", err)
	}
	if p.config.Network == nil {
		return p.fail(input, session, "network_port_missing", nil)
	}
	requiredPhase := PhaseOrder(input.Engine)[0]
	if !session.Completed("phase:" + requiredPhase) {
		return p.fail(input, session, "source_signal_prior_phase_not_ready", nil)
	}

	result := p.result(session, StatusReady, signal+":started", 0, 0)
	deviceGroups := make([][]string, 0, 3)
	if !session.Completed("device:fingerprint_v1") {
		deviceGroups = append(deviceGroups, []string{"fingerprint_v1"})
	}
	if signal == "stripe_api_call" {
		interaction := []string{}
		for _, step := range []string{"fingerprint_v2", "mouse_timings_10_v2"} {
			if !session.Completed("device:" + step) {
				interaction = append(interaction, step)
			}
		}
		if len(interaction) > 0 {
			deviceGroups = append(deviceGroups, interaction)
		}
		if !session.Completed("device:mouse_timings_10") {
			deviceGroups = append(deviceGroups, []string{"mouse_timings_10"})
		}
	}
	for _, steps := range deviceGroups {
		requests := make([]Request, 0, len(steps))
		for _, step := range steps {
			request, buildErr := BuildDeviceRequest(session, step)
			if buildErr != nil {
				return p.fail(input, session, "device_request_invalid", buildErr)
			}
			requests = append(requests, request)
		}
		current, dispatchErr := p.dispatch(ctx, input, session, "device:"+stringsJoin(steps, "+"), requests)
		result = mergeResult(result, current)
		if dispatchErr != nil {
			return result, dispatchErr
		}
	}
	if signal == "captcha_consume" {
		if err := p.resolveCaptcha(ctx, input, session); err != nil {
			return p.fail(input, session, "captcha_unavailable", err)
		}
		session.BeginCaptchaConsume()
	}
	if input.Engine == EngineOAICS && signal == "ct_action" && !session.BusinessIdentifiers.Valid() {
		return p.fail(input, session, "business_identifier_snapshot_missing", nil)
	}
	if contains([]string{"controller_load", "elements_group_create", "elements_session_success", "element_create", "element_mount", "element_ready"}, signal) {
		if session.Completed("signal:" + signal) {
			return p.result(session, StatusReady, signal+":duplicate", 0, 0), nil
		}
		if err := session.AdvanceElementLifecycle(signal); err != nil {
			return p.fail(input, session, "element_lifecycle_invalid", err)
		}
	}
	checkoutTransition := ""
	if input.Engine == EngineCS && signal == "checkout_form_completed" {
		checkoutTransition = session.BeginCheckoutFormCompletion(stringValue(session.Wire["payment_method"]))
		if checkoutTransition == "duplicate" {
			return p.result(session, StatusReady, signal+":duplicate", 0, 0), nil
		}
	}

	if signal == "stripe_api_call" {
		result.Reason = signal + ":transport_settled"
		return result, nil
	}
	names, lookupErr := ProgramsForSignal(input.Engine, signal)
	if lookupErr != nil {
		return p.fail(input, session, "source_signal_unknown", lookupErr)
	}
	if checkoutTransition == "button" {
		filtered := names[:0]
		for _, name := range names {
			if name != "payment_pages.funnel.completed" {
				filtered = append(filtered, name)
			}
		}
		names = filtered
	}
	requests := p.factory.FlushDue(session, session.Now())
	built, _, buildErr := p.factory.BuildPrograms(names, session)
	if buildErr != nil {
		return p.fail(input, session, "event_build_failed", buildErr)
	}
	requests = append(requests, built...)
	current, dispatchErr := p.dispatch(ctx, input, session, signal, requests)
	result = mergeResult(result, current)
	if dispatchErr != nil {
		return result, dispatchErr
	}
	if input.Engine == EngineOAICS && signal == "next_action" {
		lifecycle, lifecycleErr := p.Lifecycle(ctx, input, "beforeunload")
		return mergeResult(result, lifecycle), lifecycleErr
	}
	return result, nil
}

// SourceSignalWithWire applies event-specific fields for one signal and then
// restores the persistent checkout wire. Identity fields remain drift-checked.
func (p *Provider) SourceSignalWithWire(ctx context.Context, input Input, signal string, wire map[string]any) (result Result, err error) {
	session, err := p.session(input)
	if err != nil {
		return p.fail(input, nil, "runtime_unavailable", err)
	}
	if err := session.BeginEphemeralWire(wire); err != nil {
		return p.fail(input, session, "ephemeral_wire_invalid", err)
	}
	defer func() {
		if restoreErr := session.EndEphemeralWire(); restoreErr != nil && err == nil {
			result, err = p.fail(input, session, "ephemeral_wire_restore_failed", restoreErr)
		}
	}()
	base := input
	base.Wire = map[string]any{}
	return p.SourceSignal(ctx, base, signal)
}

// OperationSnapshot freezes OAICS business identifiers at the public
// createConfirmationToken boundary. CS identifiers are frozen by its initial
// mids snapshot or first /6 delivery instead.
func (p *Provider) OperationSnapshot(input Input, operation string) (Result, error) {
	if !selected(input) {
		return Result{Status: StatusDisabled, Reason: "mode_not_selected"}, nil
	}
	session, err := p.session(input)
	if err != nil {
		return p.fail(input, nil, "runtime_unavailable", err)
	}
	if input.Engine != EngineOAICS || operation != "create_confirmation_token" || !session.Completed("phase:pre_material") {
		return p.fail(input, session, "operation_snapshot_unqualified", nil)
	}
	key := stringValue(input.Wire["operation_nonce"])
	if key == "" {
		key = operation + ":" + hashText(stringValue(input.Wire["checkout_id"]))
	}
	if err := session.AdoptBusinessSnapshot("public_method_invocation:createConfirmationToken", key); err != nil {
		return p.fail(input, session, "business_identifier_unavailable", err)
	}
	return p.result(session, StatusReady, "business_identifier_frozen", 0, 0), nil
}

// ObserveNetwork projects a caller-observed Stripe request into a RUM event.
// Failures remain visible in required mode and are never silently swallowed.
func (p *Provider) ObserveNetwork(ctx context.Context, input Input, observation map[string]any) (Result, error) {
	copyInput := input
	copyInput.Wire = cloneMap(input.Wire)
	copyInput.Wire["rum"] = cloneMap(observation)
	session, err := p.session(copyInput)
	if err != nil {
		return p.fail(input, nil, "runtime_unavailable", err)
	}
	session.mu.Lock()
	session.Wire["rum"] = cloneMap(observation)
	session.mu.Unlock()
	names := []string{"rum.stripejs"}
	requests, _, err := p.factory.BuildPrograms(names, session)
	if err != nil {
		return p.fail(input, session, "rum_event_invalid", err)
	}
	return p.dispatch(ctx, input, session, "network_observation", requests)
}

func (p *Provider) Lifecycle(ctx context.Context, input Input, reason string) (Result, error) {
	if !selected(input) {
		return Result{Status: StatusDisabled, Reason: "mode_not_selected"}, nil
	}
	session, err := p.session(input)
	if err != nil {
		return p.fail(input, nil, "runtime_unavailable", err)
	}
	requests, err := p.factory.Lifecycle(session, reason)
	if err != nil {
		return p.fail(input, session, "lifecycle_invalid", err)
	}
	return p.dispatch(ctx, input, session, "lifecycle", requests)
}

func (p *Provider) session(input Input) (*Session, error) {
	key := input.InvocationID + ":" + string(input.Engine)
	p.mu.Lock()
	defer p.mu.Unlock()
	if existing := p.sessions[key]; existing != nil {
		if existing.Environment.ProfileDigest != input.Environment.ProfileDigest {
			return nil, errors.New("session_profile_drift")
		}
		if err := existing.MergeWire(input.Wire); err != nil {
			return nil, err
		}
		return existing, nil
	}
	bundle, err := p.config.Loader.Load()
	if err != nil {
		return nil, err
	}
	activity, err := bundle.Activities.Program(input.Environment.BrowserFamily, input.Engine)
	if err != nil {
		return nil, err
	}
	surface, err := bundle.DeviceSurfaces.Surface(input.Environment.BrowserFamily, input.Engine)
	if err != nil {
		return nil, err
	}
	session, err := NewSessionWithBundle(input, bundle, activity, surface, p.config.Seed)
	if err != nil {
		return nil, err
	}
	session.DeviceSurfaceSHA256 = bundle.DeviceSurfaces.Digest()
	session.ConfigureCaptcha(stringValue(input.Wire["site_key"]), stringValue(input.Wire["captcha_rqdata"]))
	p.sessions[key] = session
	return session, nil
}

func (p *Provider) resolveCaptcha(ctx context.Context, input Input, session *Session) error {
	if p.config.Captcha == nil {
		return errors.New("captcha_port_missing")
	}
	result, err := p.config.Captcha.Resolve(ctx, input.Engine, stringValue(input.Wire["site_key"]), input.Environment)
	if err != nil {
		return err
	}
	return session.BindCaptcha(result.Token)
}

func (p *Provider) dispatch(ctx context.Context, input Input, session *Session, signal string, requests []Request) (Result, error) {
	if len(requests) == 0 {
		return p.result(session, StatusReady, signal+":no_requests", 0, 0), nil
	}
	responses := make([]Response, len(requests))
	directRequests := []Request{}
	directIndices := []int{}
	for index, request := range requests {
		if request.Surface != "batch" {
			directRequests = append(directRequests, request)
			directIndices = append(directIndices, index)
			continue
		}
		queue := p.factory.Queue(session.Key + ":" + request.TransportKey)
		if err := queue.Enqueue(request); err != nil {
			return p.fail(input, session, "logger_queue_capacity_exceeded", err)
		}
		command, ok := queue.Next()
		if !ok {
			return p.fail(input, session, "logger_queue_dispatch_unavailable", nil)
		}
		settled, err := p.config.Network.Dispatch(ctx, []Request{command.Request}, 1)
		if err != nil || len(settled) != 1 {
			return p.fail(input, session, "telemetry_transport_failed", err)
		}
		responses[index] = settled[0]
		if err := queue.SettleResult(settled[0].Err != nil); err != nil {
			return p.fail(input, session, "logger_queue_settlement_failed", err)
		}
	}
	if len(directRequests) > 0 {
		directResponses, err := p.config.Network.Dispatch(ctx, directRequests, input.Policy.TelemetryMaximumInflight)
		if err != nil {
			return p.fail(input, session, "telemetry_transport_failed", err)
		}
		if len(directResponses) != len(directRequests) {
			return p.fail(input, session, "telemetry_response_count_drift", fmt.Errorf("requests=%d responses=%d", len(directRequests), len(directResponses)))
		}
		for index, response := range directResponses {
			responses[directIndices[index]] = response
		}
	}
	for index, response := range responses {
		if requests[index].TransportMode == "beacon" || response.Status != 0 || response.Err != nil {
			continue
		}
		retry := requests[index]
		retry.WithCredentials = true
		retried, retryErr := p.config.Network.Dispatch(ctx, []Request{retry}, 1)
		if retryErr != nil || len(retried) != 1 {
			return p.fail(input, session, "status_zero_retry_failed", retryErr)
		}
		responses[index] = retried[0]
		requests[index] = retry
		if responses[index].Status == 0 && responses[index].Err == nil {
			responses[index].Err = errors.New("status_zero_retry_exhausted")
		}
	}
	// sendBeacon is advisory. A declined or throwing beacon falls back to fetch
	// with the identical telemetry body; this is never a business mutation.
	for index := range responses {
		request := requests[index]
		response := responses[index]
		beaconDeclined := request.TransportMode == "beacon" && response.BeaconAccepted != nil && !*response.BeaconAccepted
		if request.TransportMode != "beacon" || (response.Err == nil && !beaconDeclined) {
			continue
		}
		fallback := request
		fallback.TransportMode = "fetch"
		fallbackResponse, fallbackErr := p.config.Network.Dispatch(ctx, []Request{fallback}, 1)
		if fallbackErr != nil || len(fallbackResponse) != 1 {
			if fallbackErr == nil {
				fallbackErr = errors.New("lifecycle_fallback_response_count_drift")
			}
			return p.fail(input, session, "lifecycle_fallback_failed", fallbackErr)
		}
		requests[index] = fallback
		responses[index] = fallbackResponse[0]
	}
	accepted := 0
	order := make([]int, len(responses))
	for index := range order {
		order[index] = index
	}
	sort.SliceStable(order, func(left, right int) bool {
		li, ri := order[left], order[right]
		if requests[li].Kind != "device" || requests[ri].Kind != "device" {
			return li < ri
		}
		lo, ro := responses[li].CompletionOrdinal, responses[ri].CompletionOrdinal
		if lo == 0 {
			lo = li + 1
		}
		if ro == 0 {
			ro = ri + 1
		}
		return lo < ro
	})
	for _, index := range order {
		response := responses[index]
		request := requests[index]
		beaconSettled := request.TransportMode == "beacon" && response.BeaconAccepted != nil && *response.BeaconAccepted
		deviceRejected := request.Kind == "device" && response.Status != 200
		if response.Err != nil || deviceRejected || (!beaconSettled && request.Kind != "device" && (response.Status < 100 || response.Status > 599)) {
			return p.fail(input, session, "telemetry_request_unsettled", response.Err)
		}
		if request.Kind == "device" {
			if err := session.BindDeviceResponse(request.Step, response.Body); err != nil {
				return p.fail(input, session, "device_response_invalid", err)
			}
			session.MarkCompleted("device:" + request.Step)
		}
		accepted++
	}
	session.MarkCompleted("signal:" + signal)
	return p.result(session, StatusReady, signal+":transport_settled", len(requests), accepted), nil
}

func stringsJoin(values []string, separator string) string {
	result := ""
	for index, value := range values {
		if index > 0 {
			result += separator
		}
		result += value
	}
	return result
}

func (p *Provider) fail(input Input, session *Session, code string, cause error) (Result, error) {
	status := StatusDegraded
	if input.Mode == ModeRequired {
		status = StatusFailed
	}
	result := Result{Status: status, Reason: code}
	if session != nil {
		result = p.result(session, status, code, 0, 0)
	}
	if input.Mode == ModeRequired {
		return result, &Failure{Code: code, Cause: cause}
	}
	return result, nil
}

func (p *Provider) result(session *Session, status Status, reason string, scheduled, accepted int) Result {
	receipt := session.Receipt()
	receipt["acceptance_semantics"] = "transport_settled_not_risk_accepted"
	receipt["remote_acceptance_proven"] = false
	identifiers := map[string]string{}
	if session.BusinessIdentifiers.Valid() {
		identifiers = map[string]string{"guid_sha256": hashText(session.BusinessIdentifiers.GUID), "muid_sha256": hashText(session.BusinessIdentifiers.MUID), "sid_sha256": hashText(session.BusinessIdentifiers.SID)}
	}
	return Result{Status: status, Reason: reason, Scheduled: scheduled, Accepted: accepted, Runtime: session.Runtime.Runtime, SessionIdentifiers: identifiers, Receipt: receipt}
}

func selected(input Input) bool {
	if input.Mode == ModeOff {
		return false
	}
	if input.Mode == ModeRequired {
		return true
	}
	digest := sha256.Sum256([]byte(input.InvocationID + "\x00" + string(input.Engine)))
	return int(binary.BigEndian.Uint32(digest[:4])%100) < input.CanaryPct
}

func mergeResult(left, right Result) Result {
	left.Scheduled += right.Scheduled
	left.Accepted += right.Accepted
	left.Reason = right.Reason
	left.Runtime = right.Runtime
	left.SessionIdentifiers = right.SessionIdentifiers
	left.Receipt = right.Receipt
	if right.Status == StatusFailed || (right.Status == StatusDegraded && left.Status != StatusFailed) || left.Status == "" {
		left.Status = right.Status
	}
	return left
}
