package vm

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
)

// ActivityProgram is selected by browser family and engine. The VM core does
// not bind itself to a Stripe.js build: callers may provide another validated
// model bundle without changing Go code.
type ActivityProgram struct {
	MouseV2    []int
	MouseFinal []int
	Digest     string
}

type activityCatalogDocument struct {
	Schema         string                                    `json:"schema"`
	Representation string                                    `json:"representation"`
	Families       map[string]map[Engine]activityProgramJSON `json:"families"`
}

type activityProgramJSON struct {
	MouseV2    []int `json:"mouse_v2_latencies"`
	MouseFinal []int `json:"mouse_final_latencies"`
}

type ActivityCatalog struct {
	programs map[string]map[Engine]ActivityProgram
	digest   string
}

func loadActivityCatalog(source fs.FS, name string) (ActivityCatalog, error) {
	bytes, digest, err := checkedResource(source, name)
	if err != nil {
		return ActivityCatalog{}, err
	}
	var document activityCatalogDocument
	if err := json.Unmarshal(bytes, &document); err != nil {
		return ActivityCatalog{}, err
	}
	if document.Schema != "se-telemetry-activity-catalog.v1" || document.Representation != "family_seeded_static" || len(document.Families) == 0 {
		return ActivityCatalog{}, errors.New("activity_catalog_invalid")
	}
	programs := make(map[string]map[Engine]ActivityProgram, len(document.Families))
	for family, engines := range document.Families {
		if family == "" {
			return ActivityCatalog{}, errors.New("activity_family_invalid")
		}
		programs[family] = map[Engine]ActivityProgram{}
		for _, engine := range []Engine{EngineCS, EngineOAICS} {
			program, ok := engines[engine]
			if !ok || !validLatencies(program.MouseV2) || !validLatencies(program.MouseFinal) {
				return ActivityCatalog{}, fmt.Errorf("activity_program_invalid:%s:%s", family, engine)
			}
			programs[family][engine] = ActivityProgram{MouseV2: append([]int(nil), program.MouseV2...), MouseFinal: append([]int(nil), program.MouseFinal...), Digest: digest}
		}
	}
	return ActivityCatalog{programs: programs, digest: digest}, nil
}

func (c ActivityCatalog) Program(family string, engine Engine) (ActivityProgram, error) {
	family = resolveFamilyAlias(family, func(candidate string) bool { _, ok := c.programs[candidate]; return ok })
	program, ok := c.programs[family][engine]
	if !ok {
		return ActivityProgram{}, fmt.Errorf("activity_program_unknown:%s:%s", family, engine)
	}
	program.MouseV2 = append([]int(nil), program.MouseV2...)
	program.MouseFinal = append([]int(nil), program.MouseFinal...)
	return program, nil
}

func (c ActivityCatalog) Digest() string { return c.digest }

func validLatencies(values []int) bool {
	if len(values) != 10 {
		return false
	}
	for _, value := range values {
		if value < 0 {
			return false
		}
	}
	return true
}

type DeviceSurface struct {
	CookieSupport                string   `json:"cookie_support"`
	DoNotTrack                   string   `json:"do_not_track"`
	PluginSurface                string   `json:"plugin_surface"`
	TouchSupport                 string   `json:"touch_support"`
	StorageSurface               string   `json:"storage_surface"`
	NavigatorLanguagesProjection string   `json:"navigator_languages_projection"`
	ScreenAvailHeightAdjustment  int      `json:"screen_avail_height_adjustment"`
	FontBitset                   string   `json:"font_bitset"`
	GraphicsConfiguration        string   `json:"graphics_configuration"`
	FlashVersion                 string   `json:"flash_version"`
	AdBlocker                    string   `json:"ad_blocker"`
	CanvasMD5                    string   `json:"canvas_md5"`
	DocumentKeys                 []string `json:"document_keys"`
	NavigatorKeys                []string `json:"navigator_keys"`
}

type deviceSurfaceDocument struct {
	Schema          string                    `json:"schema"`
	Common          DeviceSurface             `json:"common"`
	EngineOverrides map[Engine]map[string]any `json:"engine_overrides"`
	Families        map[string]map[string]any `json:"families"`
}

type DeviceSurfaceCatalog struct {
	common    DeviceSurface
	overrides map[Engine]map[string]any
	families  map[string]bool
	digest    string
}

type schemaCatalogDocument struct {
	Schema      string                       `json:"schema"`
	Definitions map[string]map[string]string `json:"definitions"`
}

type SchemaCatalog struct {
	definitions map[string]map[string]string
	digest      string
}

func loadSchemaCatalog(source fs.FS, name string) (SchemaCatalog, error) {
	bytes, digest, err := checkedResource(source, name)
	if err != nil {
		return SchemaCatalog{}, err
	}
	var document schemaCatalogDocument
	if err := json.Unmarshal(bytes, &document); err != nil {
		return SchemaCatalog{}, err
	}
	if document.Schema != "se-telemetry-event-schema-catalog.v1" || len(document.Definitions) < 30 {
		return SchemaCatalog{}, errors.New("event_schema_catalog_invalid")
	}
	return SchemaCatalog{definitions: document.Definitions, digest: digest}, nil
}

func (c SchemaCatalog) Definition(name string) map[string]string {
	definition := c.definitions[name]
	copyValue := make(map[string]string, len(definition))
	for key, value := range definition {
		copyValue[key] = value
	}
	return copyValue
}

func (c SchemaCatalog) Digest() string { return c.digest }

func loadDeviceSurfaceCatalog(source fs.FS, name string) (DeviceSurfaceCatalog, error) {
	bytes, digest, err := checkedResource(source, name)
	if err != nil {
		return DeviceSurfaceCatalog{}, err
	}
	var document deviceSurfaceDocument
	if err := json.Unmarshal(bytes, &document); err != nil {
		return DeviceSurfaceCatalog{}, err
	}
	if document.Schema != "se-telemetry-device-surface-catalog.v1" || len(document.Families) == 0 || document.Common.CanvasMD5 == "" || document.Common.FontBitset == "" {
		return DeviceSurfaceCatalog{}, errors.New("device_surface_catalog_invalid")
	}
	families := make(map[string]bool, len(document.Families))
	for family := range document.Families {
		families[family] = true
	}
	return DeviceSurfaceCatalog{common: document.Common, overrides: document.EngineOverrides, families: families, digest: digest}, nil
}

func (c DeviceSurfaceCatalog) Surface(family string, engine Engine) (DeviceSurface, error) {
	family = resolveFamilyAlias(family, func(candidate string) bool { return c.families[candidate] })
	if !c.families[family] {
		return DeviceSurface{}, fmt.Errorf("device_surface_family_unknown:%s", family)
	}
	value := c.common
	for key, replacement := range c.overrides[engine] {
		switch key {
		case "storage_surface":
			value.StorageSurface = stringValue(replacement)
		case "canvas_md5":
			value.CanvasMD5 = stringValue(replacement)
		case "font_bitset":
			value.FontBitset = stringValue(replacement)
		case "graphics_configuration":
			value.GraphicsConfiguration = stringValue(replacement)
		case "ad_blocker":
			value.AdBlocker = stringValue(replacement)
		}
	}
	value.DocumentKeys = append([]string(nil), value.DocumentKeys...)
	value.NavigatorKeys = append([]string(nil), value.NavigatorKeys...)
	return value, nil
}

func (c DeviceSurfaceCatalog) Digest() string { return c.digest }

func canonicalDigest(value any) string {
	encoded, _ := json.Marshal(value)
	digest := sha256.Sum256(encoded)
	return hex.EncodeToString(digest[:])
}

func resolveFamilyAlias(family string, exists func(string) bool) string {
	if exists(family) {
		return family
	}
	digits := ""
	for _, value := range family {
		if value >= '0' && value <= '9' {
			digits += string(value)
		}
	}
	if digits != "" {
		for _, prefix := range []string{"chromium-macos-", "google-chrome-macos-"} {
			candidate := prefix + digits
			if exists(candidate) {
				return candidate
			}
		}
	}
	return family
}
