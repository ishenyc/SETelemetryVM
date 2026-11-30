package vm

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sync"
	"time"
)

type IdentifierSet struct {
	GUID string `json:"guid"`
	MUID string `json:"muid"`
	SID  string `json:"sid"`
}

func (i IdentifierSet) Valid() bool {
	return identifierPattern.MatchString(i.GUID) && identifierPattern.MatchString(i.MUID) && identifierPattern.MatchString(i.SID)
}

var identifierPattern = regexp.MustCompile(`^[A-Za-z0-9-]{32,80}$`)

type DeviceRecord struct {
	Step                  string
	Ordinal               int
	Identifiers           IdentifierSet
	BodySHA256            string
	RequestIdentitySHA256 string
	M2Published           bool
}

type Activity struct {
	MouseV2    []int
	MouseFinal []int
}

type Session struct {
	mu sync.Mutex

	Key                        string
	Engine                     Engine
	Runtime                    Runtime
	Environment                Environment
	Wire                       map[string]any
	StartedAt                  time.Time
	Entropy                    *Entropy
	Activity                   Activity
	Surface                    DeviceSurface
	Schemas                    SchemaCatalog
	Signals                    BrowserSignals
	ActivityModelSHA256        string
	DeviceSurfaceSHA256        string
	PerformanceNowAtModuleInit float64
	DeviceOrdinal              int
	SessionID                  string
	FingerprintID              string
	FrameURL                   string

	Ledger                   []DeviceRecord
	deviceIdentities         map[string]bool
	MetricsIdentifiers       IdentifierSet
	BusinessIdentifiers      IdentifierSet
	BusinessProducer         string
	businessFrozen           bool
	businessSnapshots        map[string]businessSnapshot
	completed                map[string]bool
	phaseDigests             map[string]string
	eventCount               int
	loggerCounts             map[string]int
	virtualNow               time.Time
	captchaToken             string
	captchaConsumed          bool
	CaptchaSiteKey           string
	CaptchaRQDataSHA256      string
	CaptchaState             string
	CaptchaConsumeSource     string
	CheckoutLoggerID         string
	ElementID                string
	ControllerLoadTime       int
	checkoutCommon           OrderedObject
	elementLifecyclePosition int
	checkoutFunnelCompleted  bool
	checkoutButtonEnabled    bool
	rateWindows              map[string][]int64
	cooldownUntil            map[string]int64
	abnormalReported         map[string]bool
	diagnostics              []Diagnostic
	wireBeforeEphemeral      map[string]any
}

func NewSessionWithModels(input Input, runtime Runtime, activity ActivityProgram, surface DeviceSurface, seed []byte) (*Session, error) {
	return newSession(input, runtime, activity, surface, SchemaCatalog{}, seed)
}

func NewSessionWithBundle(input Input, bundle RuntimeBundle, activity ActivityProgram, surface DeviceSurface, seed []byte) (*Session, error) {
	return newSession(input, bundle.Runtime, activity, surface, bundle.Schemas, seed)
}

func newSession(input Input, runtime Runtime, activity ActivityProgram, surface DeviceSurface, schemas SchemaCatalog, seed []byte) (*Session, error) {
	if err := input.Validate(); err != nil {
		return nil, err
	}
	entropy, err := NewEntropy(DeriveKey(seed, input.InvocationID, string(input.Engine), input.Environment.ProfileDigest), "stripe-telemetry-vm")
	if err != nil {
		return nil, err
	}
	sessionID := stringValue(input.Wire["checkout_id"])
	if sessionID == "" {
		sessionID = entropy.UUID()
	}
	frameURL := stringValue(input.Wire["frame_url"])
	if frameURL == "" {
		frameURL = stringValue(input.Wire["document_url"])
	}
	s := &Session{
		Key:         input.InvocationID + ":" + string(input.Engine),
		Engine:      input.Engine,
		Runtime:     runtime,
		Environment: input.Environment,
		Wire:        cloneMap(input.Wire),
		StartedAt:   input.StartedAt,
		Entropy:     entropy,
		Activity:    Activity{MouseV2: append([]int(nil), activity.MouseV2...), MouseFinal: append([]int(nil), activity.MouseFinal...)},
		Surface:     surface, Schemas: schemas, ActivityModelSHA256: activity.Digest,
		PerformanceNowAtModuleInit: entropy.Decimal(1_000, 6_000, 3),
		SessionID:                  sessionID, FingerprintID: entropy.UUID(), FrameURL: frameURL,
		completed: map[string]bool{}, phaseDigests: map[string]string{}, loggerCounts: map[string]int{}, deviceIdentities: map[string]bool{}, businessSnapshots: map[string]businessSnapshot{}, rateWindows: map[string][]int64{}, cooldownUntil: map[string]int64{}, abnormalReported: map[string]bool{},
		virtualNow: input.StartedAt, CaptchaState: "absent",
		CheckoutLoggerID: entropy.UUID(), ElementID: entropy.UUID(), ControllerLoadTime: 18 + entropy.Intn(223),
	}
	s.Signals = NewBrowserSignals(input.Environment, entropy, input.Engine)
	initial := IdentifierSet{GUID: stringValue(input.Wire["initial_guid"]), MUID: stringValue(input.Wire["initial_muid"]), SID: stringValue(input.Wire["initial_sid"])}
	present := 0
	for _, value := range []string{initial.GUID, initial.MUID, initial.SID} {
		if value != "" {
			present++
		}
	}
	if present != 0 && present != 3 {
		return nil, errors.New("initial_identifier_set_partial")
	}
	if present == 3 {
		if (initial.GUID != "NA" && !identifierPattern.MatchString(initial.GUID)) || !identifierPattern.MatchString(initial.MUID) || !identifierPattern.MatchString(initial.SID) {
			return nil, errors.New("initial_identifier_invalid")
		}
		s.MetricsIdentifiers = initial
		if input.Engine == EngineCS && initial.Valid() {
			s.BusinessIdentifiers = initial
			s.BusinessProducer = "checkout_app_initial_mids_snapshot"
			s.businessSnapshots["session"] = businessSnapshot{Producer: s.BusinessProducer, Identifiers: initial}
			s.businessFrozen = true
		}
	}
	return s, nil
}

type Diagnostic struct {
	Name     string
	Payload  map[string]any
	Realm    string
	Batching bool
	Instance string
}

func (s *Session) AdmitEvent(name, elementID string, now int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := name + "\x00" + elementID
	window := s.rateWindows[key][:0]
	for _, timestamp := range s.rateWindows[key] {
		if timestamp >= now-5_000 {
			window = append(window, timestamp)
		}
	}
	if s.cooldownUntil[key] > now {
		s.rateWindows[key] = window
		return false
	}
	if len(window) >= 50 {
		s.cooldownUntil[key] = now + 10_000
		s.rateWindows[key] = window
		if !s.abnormalReported[key] {
			s.abnormalReported[key] = true
			s.diagnostics = append(s.diagnostics, Diagnostic{Name: "logger.abnormal_event_volume", Payload: map[string]any{"abnormal_event_name": name, "element_id": elementID}, Realm: "controller", Batching: true, Instance: "controller"})
		}
		return false
	}
	s.rateWindows[key] = append(window, now)
	return true
}

func (s *Session) RecordDiagnostic(value Diagnostic) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.diagnostics = append(s.diagnostics, value)
}

func (s *Session) DrainDiagnostics() []Diagnostic {
	s.mu.Lock()
	defer s.mu.Unlock()
	result := append([]Diagnostic(nil), s.diagnostics...)
	s.diagnostics = nil
	return result
}

func (s *Session) NextLoggerIdentity(realm, instance string) (string, int64, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := realm + ":" + instance
	s.loggerCounts[key]++
	s.eventCount++
	s.virtualNow = s.virtualNow.Add(time.Duration(7+s.Entropy.Intn(78)) * time.Millisecond)
	return s.Entropy.UUID(), s.virtualNow.UnixMilli(), s.loggerCounts[key]
}

func (s *Session) NextEventIdentity() (string, int64, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.eventCount++
	s.virtualNow = s.virtualNow.Add(time.Duration(7+s.Entropy.Intn(31)) * time.Millisecond)
	return s.Entropy.UUID(), s.virtualNow.UnixMilli(), s.eventCount
}

func (s *Session) AdvanceTo(at time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if at.After(s.virtualNow) {
		s.virtualNow = at
	}
}

func (s *Session) Now() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.virtualNow
}

func (s *Session) BindDeviceResponse(step string, body []byte) error {
	identity := fmt.Sprintf("%s:%d", step, len(s.Ledger)+1)
	return s.BindDeviceResponseWithIdentity(step, body, identity)
}

func (s *Session) BindDeviceResponseWithIdentity(step string, body []byte, identity string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if identity == "" || s.deviceIdentities[identity] {
		return errors.New("device_response_identity_invalid")
	}
	var ids IdentifierSet
	if err := json.Unmarshal(body, &ids); err != nil {
		return &Failure{Code: "device_response_invalid", Cause: err}
	}
	if !ids.Valid() {
		return errors.New("device_identifiers_invalid")
	}
	digest := sha256.Sum256(body)
	s.deviceIdentities[identity] = true
	m2 := step == "fingerprint_v1" || step == "fingerprint_v2"
	s.Ledger = append(s.Ledger, DeviceRecord{Step: step, Ordinal: len(s.Ledger) + 1, Identifiers: ids, BodySHA256: hex.EncodeToString(digest[:]), RequestIdentitySHA256: hashText(identity), M2Published: m2})
	if step == "fingerprint_v1" || step == "fingerprint_v2" {
		s.MetricsIdentifiers = IdentifierSet{GUID: ids.GUID, MUID: chooseIdentifier(s.MetricsIdentifiers.MUID, ids.MUID), SID: chooseIdentifier(s.MetricsIdentifiers.SID, ids.SID)}
	}
	if s.Engine == EngineCS && !s.businessFrozen && step == "fingerprint_v1" {
		s.BusinessIdentifiers = ids
		s.BusinessProducer = "checkout_app_mids_promise:first_m2_delivery"
		s.businessSnapshots["session"] = businessSnapshot{Producer: s.BusinessProducer, Identifiers: ids}
		s.businessFrozen = true
	}
	return nil
}

func chooseIdentifier(existing, candidate string) string {
	if existing == "" || (len(existing) != 42 && len(candidate) == 42) {
		return candidate
	}
	return existing
}

func (s *Session) AdoptBusinessIdentifiers(operation string) error {
	if s.Engine != EngineOAICS || operation != "create_confirmation_token" {
		return errors.New("business_identifier_adoption_unqualified")
	}
	return s.AdoptBusinessSnapshot("public_method_invocation:createConfirmationToken", operation)
}

type businessSnapshot struct {
	Producer    string
	Identifiers IdentifierSet
}

func (s *Session) AdoptBusinessSnapshot(producer, key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if producer == "" || key == "" {
		return errors.New("business_identifier_snapshot_invalid")
	}
	if !s.MetricsIdentifiers.Valid() {
		return errors.New("business_identifier_source_missing")
	}
	if existing, ok := s.businessSnapshots[key]; ok {
		if existing.Producer != producer {
			return errors.New("business_identifier_snapshot_drift")
		}
		s.BusinessIdentifiers = existing.Identifiers
	} else {
		s.businessSnapshots[key] = businessSnapshot{Producer: producer, Identifiers: s.MetricsIdentifiers}
		s.BusinessIdentifiers = s.MetricsIdentifiers
	}
	s.BusinessProducer = producer
	s.businessFrozen = true
	return nil
}

func (s *Session) MarkCompleted(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.completed[name] = true
}

func (s *Session) Completed(name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.completed[name]
}

func (s *Session) CompletePhase(phase, digest string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.completed["phase:"+phase] = true
	s.phaseDigests[phase] = digest
}

func (s *Session) PhaseDigest(phase string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.phaseDigests[phase]
}

func (s *Session) BindCaptcha(token string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if token == "" {
		return errors.New("captcha_token_missing")
	}
	s.captchaToken = token
	s.captchaConsumed = false
	s.CaptchaState = "resolved"
	return nil
}

func (s *Session) ConsumeCaptcha() (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.captchaToken == "" || s.captchaConsumed {
		return "", errors.New("captcha_token_unavailable")
	}
	s.captchaConsumed = true
	s.CaptchaState = "consumed"
	return s.captchaToken, nil
}

func (s *Session) ConfigureCaptcha(siteKey, rqdata string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	digest := ""
	if rqdata != "" {
		digest = hashText(rqdata)
	}
	if s.CaptchaSiteKey == siteKey && s.CaptchaRQDataSHA256 == digest {
		return
	}
	s.CaptchaSiteKey = siteKey
	s.CaptchaRQDataSHA256 = digest
	s.captchaToken = ""
	s.captchaConsumed = false
	s.CaptchaState = "absent"
}

func (s *Session) BeginCaptchaConsume() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.CaptchaConsumeSource = map[string]string{"resolved": "cached", "in_flight": "in_flight"}[s.CaptchaState]
	if s.CaptchaConsumeSource == "" {
		s.CaptchaConsumeSource = "fresh_execute"
	}
}

func (s *Session) AdvanceElementLifecycle(signal string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	order := []string{"controller_load", "elements_group_create", "elements_session_success", "element_create", "element_mount", "element_ready"}
	if s.elementLifecyclePosition >= len(order) || order[s.elementLifecyclePosition] != signal {
		return fmt.Errorf("element_lifecycle_out_of_order:%s", signal)
	}
	s.elementLifecyclePosition++
	return nil
}

func (s *Session) BeginCheckoutFormCompletion(paymentMethod string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.checkoutFunnelCompleted {
		s.checkoutFunnelCompleted = true
		return "funnel"
	}
	if paymentMethod != "" && !s.checkoutButtonEnabled {
		s.checkoutButtonEnabled = true
		return "button"
	}
	return "duplicate"
}

func (s *Session) MergeWire(next map[string]any) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, field := range []string{"publishable_key", "checkout_id", "currency", "country", "payment_method", "stripe_js_id", "top_origin", "document_url", "initial_guid", "initial_muid", "initial_sid"} {
		currentValue := stringValue(s.Wire[field])
		nextValue := stringValue(next[field])
		if currentValue != "" && nextValue != "" && currentValue != nextValue {
			return fmt.Errorf("wire_identity_drift:%s", field)
		}
	}
	for key, value := range next {
		s.Wire[key] = value
	}
	return nil
}

func (s *Session) BeginEphemeralWire(next map[string]any) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.wireBeforeEphemeral != nil {
		return errors.New("ephemeral_wire_already_active")
	}
	for _, field := range []string{"publishable_key", "checkout_id", "currency", "country", "payment_method", "stripe_js_id", "top_origin", "document_url", "initial_guid", "initial_muid", "initial_sid"} {
		currentValue := stringValue(s.Wire[field])
		nextValue := stringValue(next[field])
		if currentValue != "" && nextValue != "" && currentValue != nextValue {
			return fmt.Errorf("wire_identity_drift:%s", field)
		}
	}
	s.wireBeforeEphemeral = cloneMap(s.Wire)
	for key, value := range next {
		s.Wire[key] = value
	}
	return nil
}

func (s *Session) EndEphemeralWire() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.wireBeforeEphemeral == nil {
		return errors.New("ephemeral_wire_not_active")
	}
	s.Wire = s.wireBeforeEphemeral
	s.wireBeforeEphemeral = nil
	return nil
}

func (s *Session) Receipt() map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	ledger := make([]map[string]any, 0, len(s.Ledger))
	for _, entry := range s.Ledger {
		ledger = append(ledger, map[string]any{"step": entry.Step, "ordinal": entry.Ordinal, "request_identity_sha256": entry.RequestIdentitySHA256, "body_sha256": entry.BodySHA256, "m2_published": entry.M2Published, "identifiers": identifierReceipt(entry.Identifiers)})
	}
	return map[string]any{
		"runtime":                      s.Runtime.Runtime,
		"engine":                       s.Engine,
		"device_response_count":        len(s.Ledger),
		"device_response_ledger":       ledger,
		"business_identifier_bound":    s.BusinessIdentifiers.Valid(),
		"business_identifier_producer": s.BusinessProducer,
		"business_snapshot_count":      len(s.businessSnapshots),
		"completed_count":              len(s.completed),
		"profile_digest":               s.Environment.ProfileDigest,
		"activity_model_sha256":        s.ActivityModelSHA256,
		"device_surface_sha256":        s.DeviceSurfaceSHA256,
		"browser_signals":              s.Signals.Receipt(),
		"metrics_identifiers":          identifierReceipt(s.MetricsIdentifiers),
		"business_identifiers":         identifierReceipt(s.BusinessIdentifiers),
		"raw_values_redacted":          true,
	}
}

func identifierReceipt(value IdentifierSet) map[string]string {
	if !value.Valid() {
		return nil
	}
	return map[string]string{"guid_sha256": hashText(value.GUID), "muid_sha256": hashText(value.MUID), "sid_sha256": hashText(value.SID)}
}

func hashText(value string) string {
	digest := sha256.Sum256([]byte(value))
	return hex.EncodeToString(digest[:])
}

func cloneMap(value map[string]any) map[string]any {
	copyValue := make(map[string]any, len(value))
	for key, item := range value {
		copyValue[key] = item
	}
	return copyValue
}

func stringValue(value any) string {
	if value == nil {
		return ""
	}
	return fmt.Sprint(value)
}
