package server

import "sync"

// notifier wakes long-polling device config requests when the desired
// config for that device changes.
//
// It is in-process only. With several fleetd replicas, a change made on one
// replica does not wake a long-poll held by another; that device picks up
// the change on its next poll or heartbeat (which carries the desired config
// version). Postgres LISTEN/NOTIFY or Redis pub/sub would close that gap.
type notifier struct {
	mu   sync.Mutex
	subs map[string]map[chan struct{}]struct{}
}

func newNotifier() *notifier {
	return &notifier{subs: map[string]map[chan struct{}]struct{}{}}
}

func (n *notifier) subscribe(key string) chan struct{} {
	ch := make(chan struct{}, 1)
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.subs[key] == nil {
		n.subs[key] = map[chan struct{}]struct{}{}
	}
	n.subs[key][ch] = struct{}{}
	return ch
}

func (n *notifier) unsubscribe(key string, ch chan struct{}) {
	n.mu.Lock()
	defer n.mu.Unlock()
	delete(n.subs[key], ch)
	if len(n.subs[key]) == 0 {
		delete(n.subs, key)
	}
}

func (n *notifier) notify(key string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for ch := range n.subs[key] {
		select {
		case ch <- struct{}{}:
		default: // already has a pending wake-up
		}
	}
}
