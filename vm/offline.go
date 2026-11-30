package vm

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sync"
)

// OfflinePort is a deterministic, in-memory transport for local debugging.
// It never opens a socket.
type OfflinePort struct {
	mu       sync.Mutex
	Requests []Request
}

func (p *OfflinePort) Dispatch(_ context.Context, requests []Request, _ int) ([]Response, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	responses := make([]Response, len(requests))
	for index, request := range requests {
		p.Requests = append(p.Requests, request)
		responses[index] = Response{Status: 204, CompletionOrdinal: index + 1}
		if request.Kind == "device" {
			responses[index].Status = 200
			responses[index].Body = offlineIdentifiers(request)
		}
	}
	return responses, nil
}

func (p *OfflinePort) Snapshot() []Request {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]Request(nil), p.Requests...)
}

func offlineIdentifiers(request Request) []byte {
	digest := sha256.Sum256(append([]byte(request.Step+"\x00"), request.Body...))
	id := func(offset int) string {
		value := hex.EncodeToString(digest[offset : offset+8])
		return value + "-" + value + "-" + value
	}
	encoded, _ := json.Marshal(IdentifierSet{GUID: id(0), MUID: id(8), SID: id(16)})
	return encoded
}

type StaticCaptchaPort struct{ Token string }

func (p StaticCaptchaPort) Resolve(context.Context, Engine, string, Environment) (CaptchaResult, error) {
	return CaptchaResult{Token: p.Token, Receipt: map[string]any{"source": "static_local_debug"}}, nil
}
