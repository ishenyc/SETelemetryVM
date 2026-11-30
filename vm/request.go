package vm

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/url"
	"sync"
	"time"
)

type RequestFactory struct {
	mu         sync.Mutex
	schedulers map[string]*Scheduler
	queues     map[string]*TransportQueue
}

func NewRequestFactory() *RequestFactory {
	return &RequestFactory{schedulers: map[string]*Scheduler{}, queues: map[string]*TransportQueue{}}
}

func (f *RequestFactory) BuildPrograms(names []string, session *Session) ([]Request, []EventBuild, error) {
	requests := []Request{}
	builds := []EventBuild{}
	for _, name := range names {
		build, err := BuildEvent(name, session)
		if err != nil {
			return nil, builds, err
		}
		builds = append(builds, build)
		if build.Dropped {
			continue
		}
		program := build.Program
		key := program.Realm + ":" + program.Logger
		if program.Batching {
			scheduler := f.scheduler(session.Key + ":" + key)
			batches := scheduler.Enqueue(build.Event, program.Priority, session.Now())
			for _, batch := range batches {
				request, err := f.batchRequest(session, key, program.Realm, batch)
				if err != nil {
					return nil, builds, err
				}
				requests = append(requests, request)
			}
			continue
		}
		request, err := f.singleRequest(session, program, build.Event)
		if err != nil {
			return nil, builds, err
		}
		requests = append(requests, request)
	}
	for _, diagnostic := range session.DrainDiagnostics() {
		build, err := BuildDiagnosticEvent(diagnostic, session)
		if err != nil {
			return nil, builds, err
		}
		builds = append(builds, build)
		if build.Program.Batching {
			key := build.Program.Realm + ":" + build.Program.Logger
			for _, batch := range f.scheduler(session.Key+":"+key).Enqueue(build.Event, build.Program.Priority, session.Now()) {
				request, err := f.batchRequest(session, key, build.Program.Realm, batch)
				if err != nil {
					return nil, builds, err
				}
				requests = append(requests, request)
			}
		} else {
			request, err := f.singleRequest(session, build.Program, build.Event)
			if err != nil {
				return nil, builds, err
			}
			requests = append(requests, request)
		}
	}
	return requests, builds, nil
}

func (f *RequestFactory) FlushDue(session *Session, now time.Time) []Request {
	f.mu.Lock()
	keys := make([]string, 0, len(f.schedulers))
	for key := range f.schedulers {
		if len(key) >= len(session.Key)+1 && key[:len(session.Key)+1] == session.Key+":" {
			keys = append(keys, key)
		}
	}
	f.mu.Unlock()
	requests := []Request{}
	for _, fullKey := range keys {
		key := fullKey[len(session.Key)+1:]
		realm := "controller"
		if parsed := splitTransportKey(key); parsed[0] != "" {
			realm = parsed[0]
		}
		for _, batch := range f.scheduler(fullKey).Advance(now) {
			request, err := f.batchRequest(session, key, realm, batch)
			if err == nil {
				requests = append(requests, request)
			}
		}
	}
	return requests
}

func (f *RequestFactory) Lifecycle(session *Session, reason string) ([]Request, error) {
	if reason != "beforeunload" && reason != "visibilitystate" {
		return nil, errors.New("lifecycle_reason_invalid")
	}
	f.mu.Lock()
	keys := make([]string, 0, len(f.schedulers))
	for key := range f.schedulers {
		if len(key) >= len(session.Key)+1 && key[:len(session.Key)+1] == session.Key+":" {
			keys = append(keys, key)
		}
	}
	f.mu.Unlock()
	requests := []Request{}
	for _, fullKey := range keys {
		key := fullKey[len(session.Key)+1:]
		realm := splitTransportKey(key)[0]
		failureCount := f.Queue(session.Key + ":" + key).TakeFailureCount()
		for _, batch := range f.scheduler(fullKey).LifecycleFlush() {
			for index := range batch.Events {
				batch.Events[index] = append(batch.Events[index], Field{Name: "event_flush_reason", Value: reason})
				if failureCount > 0 {
					batch.Events[index] = append(batch.Events[index], Field{Name: "fetch_failure_count", Value: failureCount})
				}
			}
			request, err := f.batchRequest(session, key, realm, batch)
			if err != nil {
				return nil, err
			}
			request.TransportMode = "beacon"
			request.Lifecycle = true
			requests = append(requests, request)
		}
	}
	return requests, nil
}

func (f *RequestFactory) singleRequest(session *Session, program Program, event OrderedObject) (Request, error) {
	body, err := EncodeSingle(event)
	if err != nil {
		return Request{}, err
	}
	origin := session.Runtime.RadarOrigin
	if program.Logger == "document" {
		if parsed, err := url.Parse(stringValue(session.Wire["document_url"])); err == nil && parsed.Scheme != "" && parsed.Host != "" {
			origin = parsed.Scheme + "://" + parsed.Host
		}
	}
	request := radarRequest(session, program.Realm+":"+program.Logger, program.Realm, session.Runtime.Surfaces["single"], origin, body, program.Priority, false)
	if program.Producer == "document_start" {
		request.TransportMode = "beacon"
	}
	return request, nil
}

func (f *RequestFactory) batchRequest(session *Session, key, realm string, batch Batch) (Request, error) {
	clientID := batch.ClientID
	if clientID == "" {
		digest := sha256.Sum256([]byte(session.Key + ":" + key))
		clientID = hex.EncodeToString(digest[:8])
	}
	body, err := EncodeBatch(clientID, batch.Events)
	if err != nil {
		return Request{}, err
	}
	request := radarRequest(session, key, realm, session.Runtime.Surfaces["batch"], session.Runtime.RadarOrigin, body, batch.Priority, batch.Lifecycle)
	request.Surface = "batch"
	if batch.Lifecycle {
		request.TransportMode = "beacon"
	}
	return request, nil
}

func radarRequest(session *Session, key, realm, endpoint, origin string, body []byte, priority string, lifecycle bool) Request {
	return Request{
		Kind:    "radar",
		Surface: "single",
		URL:     endpoint,
		Method:  "POST",
		Headers: []Header{
			{Name: "Accept", Value: "application/json"}, {Name: "Content-Type", Value: "application/x-www-form-urlencoded"},
			{Name: "Origin", Value: origin}, {Name: "Referer", Value: origin + "/"},
			{Name: "Sec-Fetch-Dest", Value: "empty"}, {Name: "Sec-Fetch-Mode", Value: "cors"},
			{Name: "Sec-Fetch-Site", Value: map[bool]string{true: "same-site", false: "cross-site"}[origin == "https://js.stripe.com"]},
			{Name: "User-Agent", Value: session.Environment.UserAgent}, {Name: "Accept-Language", Value: session.Environment.AcceptLanguage},
		},
		Body:            body,
		Timeout:         10 * time.Second,
		KeepAlive:       true,
		WithCredentials: false,
		Priority:        priority,
		TransportMode:   "fetch",
		TransportKey:    key,
		TransportRealm:  realm,
		Lifecycle:       lifecycle,
	}
}

func (f *RequestFactory) scheduler(key string) *Scheduler {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.schedulers[key] == nil {
		f.schedulers[key] = NewScheduler(5, DefaultBatchDelay)
	}
	return f.schedulers[key]
}

func (f *RequestFactory) Queue(key string) *TransportQueue {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.queues[key] == nil {
		f.queues[key] = NewTransportQueue(DefaultQueueBytes)
	}
	return f.queues[key]
}

func splitTransportKey(key string) [2]string {
	for i := range key {
		if key[i] == ':' {
			return [2]string{key[:i], key[i+1:]}
		}
	}
	return [2]string{key, ""}
}
