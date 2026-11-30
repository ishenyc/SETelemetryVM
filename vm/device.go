package vm

import (
	"crypto/md5"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

func BuildDeviceRequest(session *Session, step string) (Request, error) {
	if !contains(DeviceSequence(session.Engine), step) {
		return Request{}, errors.New("device_step_unqualified")
	}
	document, err := deviceDocument(session, step)
	if err != nil {
		return Request{}, err
	}
	body, err := EncodeDevice(document)
	if err != nil {
		return Request{}, err
	}
	return Request{
		Kind:    "device",
		Surface: "device",
		Step:    step,
		URL:     session.Runtime.Surfaces["device"],
		Method:  "POST",
		Headers: []Header{
			{Name: "Accept", Value: "*/*"}, {Name: "Content-Type", Value: "text/plain;charset=UTF-8"},
			{Name: "Origin", Value: session.Runtime.DeviceOrigin}, {Name: "Referer", Value: session.Runtime.DeviceOrigin + "/"},
			{Name: "Sec-Fetch-Dest", Value: "empty"}, {Name: "Sec-Fetch-Mode", Value: "cors"}, {Name: "Sec-Fetch-Site", Value: "cross-site"},
			{Name: "User-Agent", Value: session.Environment.UserAgent}, {Name: "Accept-Language", Value: session.Environment.AcceptLanguage},
		},
		Body:            body,
		KeepAlive:       true,
		Priority:        "high",
		TransportMode:   "fetch",
		TransportKey:    "device",
		TransportRealm:  "device",
		WithCredentials: false,
	}, nil
}

func deviceDocument(session *Session, step string) (OrderedObject, error) {
	env := session.Environment
	ids := session.MetricsIdentifiers
	switch step {
	case "fingerprint_v1", "fingerprint_v2":
		version := 1
		if step == "fingerprint_v2" {
			version = 2
		}
		withIDs := version == 2
		if withIDs && !ids.Valid() {
			return nil, errors.New("fingerprint_identifiers_unavailable")
		}
		values, err := deviceFeatureValues(env, session.Surface)
		if err != nil {
			return nil, err
		}
		timing, err := GenerateDeviceTiming(version, session.DeviceOrdinal, session.Entropy)
		if err != nil {
			return nil, err
		}
		session.DeviceOrdinal++
		features := OrderedObject{}
		joined := []string{}
		for _, name := range []string{"a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l", "m", "n", "o"} {
			joined = append(joined, values[name])
			record := OrderedObject{{Name: "v", Value: values[name]}, {Name: "t", Value: timing.Features[name].T}}
			if timing.Features[name].AT > 0 {
				record = append(record, Field{Name: "at", Value: timing.Features[name].AT})
			}
			features = append(features, Field{Name: name, Value: record})
		}
		identifier := md5.Sum([]byte(strings.Join(joined, " ")))
		referrer, err := HashURL(stringValue(session.Wire["document_referrer"]))
		if err != nil {
			return nil, err
		}
		frameBinding, err := HashTimestamp(hex.EncodeToString(session.Entropy.Bytes(10)), session.StartedAt.UnixMilli())
		if err != nil {
			return nil, err
		}
		muid, sid := "NA", "NA"
		if withIDs {
			muid, sid = ids.MUID, ids.SID
		}
		documentHost := ""
		if parsed, parseErr := url.Parse(stringValue(session.Wire["document_url"])); parseErr == nil {
			documentHost = parsed.Hostname()
		}
		referrerHost := ""
		if parsed, parseErr := url.Parse(stringValue(session.Wire["document_referrer"])); parseErr == nil {
			referrerHost = parsed.Hostname()
		}
		browser := OrderedObject{
			{Name: "a", Value: referrer}, {Name: "b", Value: session.FrameURL}, {Name: "c", Value: HashTitle(stringValue(session.Wire["document_title"]))},
			{Name: "d", Value: muid}, {Name: "e", Value: sid}, {Name: "f", Value: false}, {Name: "g", Value: true}, {Name: "h", Value: true},
			{Name: "i", Value: session.Surface.DocumentKeys}, {Name: "j", Value: session.Surface.NavigatorKeys},
			{Name: "n", Value: session.PerformanceNowAtModuleInit}, {Name: "u", Value: documentHost}, {Name: "w", Value: frameBinding},
		}
		if referrerHost != "" {
			browser = append(browser, Field{Name: "v", Value: referrerHost})
		}
		return OrderedObject{{Name: "v2", Value: version}, {Name: "id", Value: hex.EncodeToString(identifier[:])}, {Name: "t", Value: timing.Total}, {Name: "tag", Value: "$npm_package_version"}, {Name: "src", Value: "js"}, {Name: "a", Value: features}, {Name: "b", Value: browser}, {Name: "h", Value: hex.EncodeToString(session.Entropy.Bytes(10))}}, nil
	case "mouse_timings_10_v2":
		if !ids.Valid() {
			return nil, errors.New("mouse_identifiers_unavailable")
		}
		return OrderedObject{{Name: "muid", Value: ids.MUID}, {Name: "sid", Value: ids.SID}, {Name: "url", Value: session.FrameURL}, {Name: "source", Value: "mouse-timings-10-v2"}, {Name: "data", Value: session.Activity.MouseV2}}, nil
	case "mouse_timings_10":
		if !ids.Valid() {
			return nil, errors.New("mouse_identifiers_unavailable")
		}
		return OrderedObject{{Name: "muid", Value: ids.MUID}, {Name: "sid", Value: ids.SID}, {Name: "url", Value: session.FrameURL}, {Name: "source", Value: "mouse-timings-10"}, {Name: "data", Value: session.Activity.MouseFinal}}, nil
	default:
		return nil, errors.New("device_step_unknown")
	}
}

func deviceFeatureValues(env Environment, surface DeviceSurface) (map[string]string, error) {
	if surface.PluginSurface == "" {
		surface.PluginSurface = env.PluginSurface
	}
	if surface.NavigatorLanguagesProjection == "" {
		surface.NavigatorLanguagesProjection = "primary_language_only"
	}
	if surface.NavigatorLanguagesProjection != "primary_language_only" {
		return nil, errors.New("device_language_projection_unqualified")
	}
	doNotTrack := "false"
	if env.DoNotTrack == true || stringValue(env.DoNotTrack) == "1" || stringValue(env.DoNotTrack) == "true" {
		doNotTrack = "true"
	}
	values := map[string]string{
		"a": strconv.FormatBool(env.CookieEnabled), "b": doNotTrack, "c": env.Language, "d": env.Platform,
		"e": surface.PluginSurface,
		"f": fmt.Sprintf("%dw_%dh_%dd_%gr", env.ScreenAvailWidth, env.ScreenAvailHeight+surface.ScreenAvailHeightAdjustment, env.ScreenColorDepth, env.DevicePixelRatio),
		"g": strconv.FormatFloat(float64(-env.TimezoneOffsetMinute)/60, 'f', -1, 64),
		"h": strconv.FormatBool(env.MaxTouchPoints > 0), "i": surface.StorageSurface, "j": surface.FontBitset,
		"k": surface.GraphicsConfiguration, "l": env.UserAgent, "m": surface.FlashVersion, "n": surface.AdBlocker, "o": surface.CanvasMD5,
	}
	for _, key := range []string{"a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "l", "n", "o"} {
		if values[key] == "" {
			return nil, fmt.Errorf("device_surface_value_missing:%s", key)
		}
	}
	return values, nil
}

func contains(values []string, wanted string) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}
