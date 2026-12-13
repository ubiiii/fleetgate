package server

import (
	"context"
	"sync"
	"time"

	"github.com/ubiiii/fleetgate/internal/store"
)

// heartbeatBuffer coalesces heartbeats in memory so that N devices
// heartbeating every second cost one batched UPDATE per flush interval
// instead of N single-row commits. Measured with loadsim against Postgres on
// a spinning disk, per-heartbeat commits (one fsync each) were the
// bottleneck; see README.
//
// Trade-off: last_seen_at and the reported firmware version lag by up to
// one flush interval, and a crash loses at most one interval of presence
// data (which the next heartbeat restores). Security-relevant checks
// (certificate and revocation) are never buffered.
type heartbeatBuffer struct {
	mu      sync.Mutex
	pending map[string]store.Heartbeat // latest heartbeat per device
}

func (b *heartbeatBuffer) add(hb store.Heartbeat) {
	b.mu.Lock()
	b.pending[hb.TenantID+"/"+hb.DeviceID] = hb
	b.mu.Unlock()
}

func (b *heartbeatBuffer) drain() []store.Heartbeat {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.pending) == 0 {
		return nil
	}
	out := make([]store.Heartbeat, 0, len(b.pending))
	for _, hb := range b.pending {
		out = append(out, hb)
	}
	b.pending = make(map[string]store.Heartbeat, len(out))
	return out
}

// RunHeartbeatFlusher writes buffered heartbeats every
// HeartbeatFlushInterval until ctx is done, then flushes once more.
func (s *Server) RunHeartbeatFlusher(ctx context.Context) {
	if s.cfg.HeartbeatFlushInterval <= 0 {
		return
	}
	t := time.NewTicker(s.cfg.HeartbeatFlushInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			s.flushHeartbeats(context.Background())
			return
		case <-t.C:
			s.flushHeartbeats(ctx)
		}
	}
}

func (s *Server) flushHeartbeats(ctx context.Context) {
	batch := s.hb.drain()
	if len(batch) == 0 {
		return
	}
	if err := s.st.RecordHeartbeats(ctx, batch); err != nil {
		s.log.Error("heartbeat flush failed", "count", len(batch), "err", err)
	}
}
