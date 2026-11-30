package vm

import (
	"errors"
	"fmt"
	"strings"
)

// EnvironmentFromProfile projects a host-owned browser profile into the VM.
// It intentionally does not require an X1/X2/Core schema or a Stripe.js build;
// the host is responsible for the profile's provenance and immutability.
func EnvironmentFromProfile(profile map[string]any, transportHeaders map[string]string) (Environment, error) {
	headers := map[string]string{}
	for name, value := range transportHeaders {
		headers[strings.ToLower(name)] = value
	}
	runtime, _ := profile["runtime_observations"].(map[string]any)
	family, _ := profile["browser_family"].(map[string]any)
	environment := Environment{
		BrowserFamily:  firstNonEmpty(stringValue(family["family_id"]), stringValue(profile["browser_family_id"])),
		UserAgent:      firstNonEmpty(strings.TrimSpace(headers["user-agent"]), stringValue(profile["user_agent"])),
		AcceptLanguage: firstNonEmpty(strings.TrimSpace(headers["accept-language"]), stringValue(profile["accept_language"])),
		Language:       stringValue(profile["language"]), Languages: stringSlice(profile["languages"]), Platform: stringValue(profile["navigator_platform"]),
		PluginSurface: pluginSurface(runtime), ScreenWidth: int(intValue(profile["screen_width"])), ScreenHeight: int(intValue(profile["screen_height"])),
		ScreenAvailWidth: int(intValue(profile["screen_avail_width"])), ScreenAvailHeight: int(intValue(profile["screen_avail_height"])), ScreenColorDepth: int(intValue(profile["screen_color_depth"])),
		DevicePixelRatio: floatValue(profile["device_pixel_ratio"]), HardwareConcurrency: int(intValue(profile["hardware_concurrency"])), DeviceMemory: floatValue(runtime["device_memory"]),
		Timezone: stringValue(profile["timezone"]), TimezoneOffsetMinute: int(intValue(profile["timezone_offset_minutes"])), CookieEnabled: boolValue(runtime["cookie_enabled"]), DoNotTrack: runtime["do_not_track"],
		MaxTouchPoints: int(intValue(runtime["max_touch_points"])), ProfileDigest: canonicalDigest(profile), OperatingSystem: stringValue(profile["operating_system"]), Browser: stringValue(profile["browser_name"]),
	}
	if environment.Language == "" && len(environment.Languages) > 0 {
		environment.Language = environment.Languages[0]
	}
	if err := environment.Validate(); err != nil {
		return Environment{}, err
	}
	if environment.ScreenAvailWidth > environment.ScreenWidth || environment.ScreenAvailHeight > environment.ScreenHeight {
		return Environment{}, errors.New("profile_screen_bounds_invalid")
	}
	return environment, nil
}

func pluginSurface(runtime map[string]any) string {
	plugins, _ := runtime["plugins"].([]any)
	mimeTypes, _ := runtime["mime_types"].([]any)
	suffixes := map[string]string{}
	for _, item := range mimeTypes {
		if value, ok := item.(map[string]any); ok {
			suffixes[stringValue(value["type"])] = stringValue(value["suffixes"])
		}
	}
	values := []string{}
	for _, item := range plugins {
		plugin, ok := item.(map[string]any)
		if !ok || stringValue(plugin["name"]) == "" || stringValue(plugin["filename"]) == "" {
			continue
		}
		types := []string{}
		for _, mime := range stringSlice(plugin["mime_types"]) {
			types = append(types, mime+","+suffixes[mime])
		}
		values = append(values, fmt.Sprintf("%s,%s,%s", stringValue(plugin["name"]), stringValue(plugin["filename"]), strings.Join(types, "++")))
	}
	return strings.Join(values, ", ")
}

func floatValue(value any) float64 {
	switch value := value.(type) {
	case float64:
		return value
	case float32:
		return float64(value)
	case int:
		return float64(value)
	case int64:
		return float64(value)
	default:
		return 0
	}
}
