package vm

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"strings"
	"sync"
)

//go:embed resources/*.json resources/*.sha256
var embeddedResources embed.FS

type Runtime struct {
	Schema                 string            `json:"schema"`
	Runtime                string            `json:"runtime"`
	Status                 string            `json:"status"`
	Engines                []Engine          `json:"engines"`
	Surfaces               map[string]string `json:"surfaces"`
	DeviceOrigin           string            `json:"device_origin"`
	RadarOrigin            string            `json:"radar_origin"`
	ActivityModel          string            `json:"activity_model"`
	ProtocolCoreComplete   bool              `json:"protocol_core_complete"`
	RemoteAcceptanceProven bool              `json:"remote_acceptance_proven"`
	Digest                 string            `json:"-"`
}

type RuntimeBundle struct {
	Runtime        Runtime
	Activities     ActivityCatalog
	DeviceSurfaces DeviceSurfaceCatalog
	Schemas        SchemaCatalog
}

type Loader struct {
	fs   fs.FS
	once sync.Once
	data RuntimeBundle
	err  error
}

func NewEmbeddedLoader() *Loader { return &Loader{fs: embeddedResources} }

func NewLoader(source fs.FS) *Loader { return &Loader{fs: source} }

// Load is deliberately lazy. Merely importing the package cannot affect a
// host's unrelated readiness path.
func (l *Loader) Load() (RuntimeBundle, error) {
	l.once.Do(func() {
		l.data.Runtime, l.err = loadRuntime(l.fs, "resources/runtime-v1.json")
		if l.err != nil {
			return
		}
		l.data.Activities, l.err = loadActivityCatalog(l.fs, "resources/activity-catalog-v1.json")
		if l.err != nil {
			return
		}
		l.data.DeviceSurfaces, l.err = loadDeviceSurfaceCatalog(l.fs, "resources/device-surface-v1.json")
		if l.err != nil {
			return
		}
		l.data.Schemas, l.err = loadSchemaCatalog(l.fs, "resources/event-schema-v1.json")
	})
	return l.data, l.err
}

func loadRuntime(source fs.FS, name string) (Runtime, error) {
	bytes, digest, err := checkedResource(source, name)
	if err != nil {
		return Runtime{}, err
	}
	var model Runtime
	if err := json.Unmarshal(bytes, &model); err != nil {
		return Runtime{}, err
	}
	model.Digest = digest
	if model.Schema != "se-telemetry-runtime.v1" || model.Runtime == "" || model.Status != "generic_core" || !model.ProtocolCoreComplete {
		return Runtime{}, errors.New("runtime_model_invalid")
	}
	if len(model.Engines) != 2 || model.Surfaces["single"] == "" || model.Surfaces["batch"] == "" || model.Surfaces["device"] == "" {
		return Runtime{}, errors.New("runtime_contract_incomplete")
	}
	return model, nil
}

func checkedResource(source fs.FS, name string) ([]byte, string, error) {
	bytes, err := fs.ReadFile(source, name)
	if err != nil {
		return nil, "", err
	}
	sidecar, err := fs.ReadFile(source, name+".sha256")
	if err != nil {
		return nil, "", err
	}
	expected := strings.Fields(string(sidecar))
	if len(expected) == 0 || len(expected[0]) != 64 {
		return nil, "", errors.New("resource_sidecar_invalid")
	}
	digest := sha256.Sum256(bytes)
	actual := hex.EncodeToString(digest[:])
	if actual != expected[0] {
		return nil, "", errors.New("resource_hash_mismatch")
	}
	return bytes, actual, nil
}
