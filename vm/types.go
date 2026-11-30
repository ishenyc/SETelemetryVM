package vm

import (
	"context"
	"errors"
	"time"
)

type Engine string

const (
	EngineCS    Engine = "cs"
	EngineOAICS Engine = "oaics"
)

func (e Engine) Valid() bool { return e == EngineCS || e == EngineOAICS }

type Mode string

const (
	ModeOff      Mode = "off"
	ModeCanary   Mode = "canary"
	ModeRequired Mode = "required"
)

func (m Mode) Valid() bool { return m == ModeOff || m == ModeCanary || m == ModeRequired }

type Status string

const (
	StatusDisabled Status = "disabled"
	StatusReady    Status = "ready"
	StatusDegraded Status = "degraded"
	StatusFailed   Status = "failed"
)

type Header struct {
	Name  string
	Value string
}

type Request struct {
	Kind             string
	Surface          string
	Step             string
	URL              string
	Method           string
	Headers          []Header
	Body             []byte
	Timeout          time.Duration
	KeepAlive        bool
	WithCredentials  bool
	Priority         string
	TransportMode    string
	TransportKey     string
	TransportRealm   string
	Lifecycle        bool
	OriginalMutation bool
}

type Response struct {
	Status            int
	Body              []byte
	Err               error
	CompletionOrdinal int
	BeaconAccepted    *bool
}

type NetworkPort interface {
	Dispatch(ctx context.Context, requests []Request, maximumInflight int) ([]Response, error)
}

type CaptchaResult struct {
	Token   string
	Receipt map[string]any
}

type CaptchaPort interface {
	Resolve(ctx context.Context, engine Engine, siteKey string, environment Environment) (CaptchaResult, error)
}

type Environment struct {
	BrowserFamily        string
	UserAgent            string
	AcceptLanguage       string
	Language             string
	Languages            []string
	Platform             string
	PluginSurface        string
	ScreenWidth          int
	ScreenHeight         int
	ScreenAvailWidth     int
	ScreenAvailHeight    int
	ScreenColorDepth     int
	DevicePixelRatio     float64
	HardwareConcurrency  int
	DeviceMemory         float64
	Timezone             string
	TimezoneOffsetMinute int
	CookieEnabled        bool
	DoNotTrack           any
	MaxTouchPoints       int
	ProfileDigest        string
	OperatingSystem      string
	Browser              string
}

func (e Environment) OSName() string {
	if e.OperatingSystem != "" {
		return e.OperatingSystem
	}
	if e.Platform == "MacIntel" {
		return "MacOS"
	}
	return e.Platform
}

func (e Environment) BrowserName() string {
	if e.Browser != "" {
		return e.Browser
	}
	return "Chrome"
}

func (e Environment) Validate() error {
	if e.BrowserFamily == "" || e.UserAgent == "" || e.AcceptLanguage == "" || e.Language == "" || len(e.Languages) == 0 {
		return errors.New("environment_identity_incomplete")
	}
	if e.Platform == "" || e.PluginSurface == "" || e.Timezone == "" || e.ProfileDigest == "" {
		return errors.New("environment_surface_incomplete")
	}
	if e.ScreenWidth < 1 || e.ScreenHeight < 1 || e.ScreenAvailWidth < 1 || e.ScreenAvailHeight < 1 || e.ScreenColorDepth < 1 {
		return errors.New("environment_screen_invalid")
	}
	if e.DevicePixelRatio <= 0 || e.HardwareConcurrency < 1 || e.DeviceMemory <= 0 || e.MaxTouchPoints < 0 {
		return errors.New("environment_hardware_invalid")
	}
	return nil
}

type AttemptPolicy struct {
	TelemetryMaximumInflight int
}

func (p AttemptPolicy) Validate() error {
	if p.TelemetryMaximumInflight < 1 || p.TelemetryMaximumInflight > 32 {
		return errors.New("telemetry_maximum_inflight_invalid")
	}
	return nil
}

type Input struct {
	InvocationID string
	Engine       Engine
	Mode         Mode
	CanaryPct    int
	Environment  Environment
	Wire         map[string]any
	Policy       AttemptPolicy
	StartedAt    time.Time
}

func (i Input) Validate() error {
	if i.InvocationID == "" || !i.Engine.Valid() || !i.Mode.Valid() {
		return errors.New("input_identity_invalid")
	}
	if i.CanaryPct < 0 || i.CanaryPct > 100 {
		return errors.New("canary_percent_invalid")
	}
	if err := i.Environment.Validate(); err != nil {
		return err
	}
	if err := i.Policy.Validate(); err != nil {
		return err
	}
	if i.StartedAt.IsZero() {
		return errors.New("started_at_required")
	}
	return nil
}

type Result struct {
	Status             Status
	Reason             string
	Scheduled          int
	Accepted           int
	Runtime            string
	SessionIdentifiers map[string]string
	Receipt            map[string]any
}

func (r Result) OK() bool { return r.Status == StatusReady || r.Status == StatusDisabled }

type Failure struct {
	Code  string
	Cause error
}

func (e *Failure) Error() string {
	if e.Cause == nil {
		return e.Code
	}
	return e.Code + ": " + e.Cause.Error()
}

func (e *Failure) Unwrap() error { return e.Cause }
