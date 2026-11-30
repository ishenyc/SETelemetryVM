package vm

import (
	"errors"
	"sync"
	"time"
)

const (
	DefaultBatchDelay = time.Second
	DefaultQueueBytes = 50 * 1024
	DefaultBatchBytes = 32 * 1024
)

type Batch struct {
	ClientID  string
	Events    []OrderedObject
	Priority  string
	Lifecycle bool
}

type scheduledEvent struct {
	event    OrderedObject
	priority string
	created  time.Time
}

type Scheduler struct {
	mu       sync.Mutex
	pending  []scheduledEvent
	maxBatch int
	delay    time.Duration
}

func NewScheduler(maxBatch int, delay time.Duration) *Scheduler {
	if maxBatch < 1 {
		maxBatch = 5
	}
	if delay <= 0 {
		delay = DefaultBatchDelay
	}
	return &Scheduler{maxBatch: maxBatch, delay: delay}
}

func (s *Scheduler) Enqueue(event OrderedObject, priority string, created time.Time) []Batch {
	s.mu.Lock()
	defer s.mu.Unlock()
	clientID := "stripe-js"
	clean := OrderedObject{}
	for _, field := range event {
		if field.Name == "client_id" {
			if value := stringValue(field.Value); value != "" {
				clientID = value
			}
			continue
		}
		clean = append(clean, field)
	}
	if len(s.pending) > 0 {
		probe := make([]OrderedObject, 0, len(s.pending)+1)
		for _, item := range s.pending {
			probe = append(probe, item.event)
		}
		probe = append(probe, clean)
		if body, err := EncodeBatch(clientID, probe); err == nil && len(body) >= DefaultBatchBytes {
			flushed := s.flushLocked(false)
			s.pending = append(s.pending, scheduledEvent{event: clean, priority: priority, created: created})
			if priority == "high" || len(s.pending) >= s.maxBatch {
				flushed = append(flushed, s.flushLocked(false)...)
			}
			return flushed
		}
	}
	s.pending = append(s.pending, scheduledEvent{event: clean, priority: priority, created: created})
	if priority == "high" || len(s.pending) >= s.maxBatch {
		return s.flushLocked(false)
	}
	return nil
}

func (s *Scheduler) Advance(now time.Time) []Batch {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.pending) == 0 || now.Sub(s.pending[0].created) < s.delay {
		return nil
	}
	return s.flushLocked(false)
}

func (s *Scheduler) LifecycleFlush() []Batch {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.flushLocked(true)
}

func (s *Scheduler) flushLocked(lifecycle bool) []Batch {
	if len(s.pending) == 0 {
		return nil
	}
	events := make([]OrderedObject, 0, len(s.pending))
	priority := "normal"
	for _, item := range s.pending {
		events = append(events, item.event)
		if item.priority == "high" {
			priority = "high"
		}
	}
	s.pending = nil
	return []Batch{{ClientID: "stripe-js", Events: events, Priority: priority, Lifecycle: lifecycle}}
}

type QueueCommand struct {
	Request Request
	Bytes   int
}

type TransportQueue struct {
	mu       sync.Mutex
	maximum  int
	queued   []QueueCommand
	used     int
	inflight bool
	failures int
}

func NewTransportQueue(maximum int) *TransportQueue {
	if maximum < 1 {
		maximum = DefaultQueueBytes
	}
	return &TransportQueue{maximum: maximum}
}

func (q *TransportQueue) Enqueue(request Request) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	size := len(request.Body)
	if size > q.maximum || q.used+size > q.maximum {
		return errors.New("logger_queue_capacity_exceeded")
	}
	q.queued = append(q.queued, QueueCommand{Request: request, Bytes: size})
	q.used += size
	return nil
}

func (q *TransportQueue) Next() (QueueCommand, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.inflight || len(q.queued) == 0 {
		return QueueCommand{}, false
	}
	q.inflight = true
	return q.queued[0], true
}

func (q *TransportQueue) Settle() error {
	return q.SettleResult(false)
}

func (q *TransportQueue) SettleResult(rejected bool) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	if !q.inflight || len(q.queued) == 0 {
		return errors.New("logger_queue_settle_without_inflight")
	}
	q.used -= q.queued[0].Bytes
	q.queued = q.queued[1:]
	q.inflight = false
	if rejected {
		q.failures++
	}
	return nil
}

func (q *TransportQueue) TakeFailureCount() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	value := q.failures
	q.failures = 0
	return value
}

func (q *TransportQueue) Len() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.queued)
}
