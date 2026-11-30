# SETelemetryVM

**Version 1.9.0** · Author: **iShenyc**

An independent Go implementation of the Stripe browser-telemetry protocol core
used by CS (`cs_live` Payment Page) and OAICS checkout flows.

The VM is model-bundle driven rather than pinned to a named Stripe.js build. It
does not execute remote JavaScript, use Node/V8, replay HAR bodies, or include a
real network client. A host must explicitly provide `NetworkPort` and may load
new hash-locked model resources through `vm.NewLoader`.

## Capabilities

- ordered `/0` form encoding;
- ordered `/b` batch encoding;
- `/6` compact JSON → JavaScript `encodeURIComponent` → padded Base64;
- nested Stripe form encoding and JavaScript integer-key ordering;
- CS and OAICS source-signal event catalogs;
- six-family device-surface and activity catalogs;
- generic browser-profile projection and Elements-session projection;
- 15-feature `/6` fingerprints, timing, URL/title/frame binding and mouse data;
- device-response ledger and frozen business identifier snapshots;
- source-driven phase lifecycle and explicit operation snapshots;
- event factory, typed-error projection, schema abridgement/redaction and RUM;
- virtual-time scheduler, 32 kB batching, 50 kB FIFO and lifecycle fallback;
- explicit `off`, `canary`, and fail-closed `required` modes;
- lazy runtime loading with hash-locked embedded resources;
- an offline host port and deterministic demo.

## Evidence levels

The implementation deliberately distinguishes:

1. **protocol-core behavior** — state, events, codecs, queues and lineages;
2. **model-bundle projection** — device/browser values selected by family;
3. **natural dynamic values** — event IDs, timestamps, nonces and activity;
4. **unproven remote acceptance** — no claim is made that a remote risk system
   accepted or acted on these requests.

## Quick start

```bash
go build ./...
go vet ./...
go run ./cmd/setelemetryvm-demo -engine cs
go run ./cmd/setelemetryvm-demo -engine oaics
```

The demo prints redacted request metadata and never performs network I/O.

## Safety boundary

- No default HTTP client is provided.
- `NetworkPort` receives encoded requests and returns typed responses.
- Telemetry success means transport settlement only, never risk acceptance or
  payment approval.
- No telemetry result authorizes replay of a business mutation.
- `required` mode fails closed for missing CAPTCHA, network failures, response
  count drift, invalid device identifiers, and event/schema violations.

The public API is intentionally small: `vm.Provider` orchestrates explicit
source signals through caller-supplied `NetworkPort` and `CaptchaPort`
interfaces. `Session` owns device-response lineage and frozen business
identifiers; telemetry settlement never authorizes a payment mutation.

`Provider.Phase` advances phase state and bootstrap only. Browser events are
created exclusively by `Provider.SourceSignal`, so a phase transition cannot
fabricate a user action. `Provider.OperationSnapshot` freezes OAICS business
identifiers at the public confirmation-token boundary.

## Package map

| Protocol concern | Go implementation |
| --- | --- |
| runtime/model loading | `vm/runtime.go`, `vm/models.go` |
| profile/environment projection | `vm/profile.go`, `vm/browser.go` |
| activity and device timing | `vm/models.go`, `vm/timing.go` |
| Elements response projection | `vm/elements.go` |
| events, schema and redaction | `vm/event.go`, `vm/schema.go` |
| logger scheduling and transport FIFO | `vm/logger.go`, `vm/request.go` |
| identifier/session state | `vm/session.go` |
| URL/title/frame binding | `vm/urlhash.go` |
| wire codecs | `vm/codec.go` |
| phase/source/operation orchestration | `vm/provider.go` |
| source closure | `vm/sourceclosure.go` |

The embedded resources are a replaceable default model bundle. Their filenames
and schemas are generic; no Stripe.js build identifier is compiled into the Go
API or resource identity.

## Library use

```go
package main

import (
    "github.com/ishenyc/setelemetryvm/vm"
)

func main() {
    transport := &vm.OfflinePort{}
    provider, err := vm.NewProvider(vm.Config{
        Seed:    []byte("replace-with-at-least-16-secret-bytes"),
        Network: transport,
        Captcha: vm.StaticCaptchaPort{Token: "local-demo-token"},
    })
    if err != nil {
        panic(err)
    }

    _ = provider
}
```

The repository deliberately supplies no HTTP client. An integrating host owns
transport, proxy, cookie, persistence, deadline and retry behavior. Telemetry
settlement never authorizes a payment mutation.

## Versioning

The package follows semantic versioning. `vm.Version` contains the library
version. Model bundles are independently hash-locked and can be replaced
without binding the Go API to a particular JavaScript build identifier.

## License

No open-source license has been selected yet. Add a `LICENSE` file before the
public release.

