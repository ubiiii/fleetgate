package server

import (
	"context"
	"testing"
	"time"

	"github.com/ubiiii/fleetgate/internal/store"
	"github.com/ubiiii/fleetgate/internal/store/memstore"
)

func TestHeartbeatBufferCoalescesAndFlushes(t *testing.T) {
	st := memstore.New()
	ctx := context.Background()
	_ = st.CreateTenant(ctx, store.Tenant{ID: "t"})
	_ = st.CreateDevice(ctx, store.Device{ID: "d", TenantID: "t", FirmwareVersion: "1.0.0"})
	s := &Server{st: st, hb: &heartbeatBuffer{pending: map[string]store.Heartbeat{}}, cfg: Config{HeartbeatFlushInterval: time.Second}}
	s.log = discardLogger()

	t1 := time.Date(2026, 1, 1, 0, 0, 1, 0, time.UTC)
	t2 := t1.Add(time.Second)
	s.hb.add(store.Heartbeat{TenantID: "t", DeviceID: "d", FirmwareVersion: "1.0.0", At: t1})
	s.hb.add(store.Heartbeat{TenantID: "t", DeviceID: "d", FirmwareVersion: "1.1.0", At: t2})
	if d, _ := st.GetDevice(ctx, "t", "d"); d.LastSeenAt != nil {
		t.Fatal("buffered heartbeat written before flush")
	}
	if n := len(s.hb.pending); n != 1 {
		t.Fatalf("pending = %d, want 1 (coalesced per device)", n)
	}
	s.flushHeartbeats(ctx)
	d, _ := st.GetDevice(ctx, "t", "d")
	if d.LastSeenAt == nil || !d.LastSeenAt.Equal(t2) || d.FirmwareVersion != "1.1.0" {
		t.Fatalf("after flush: %+v", d)
	}
	if len(s.hb.drain()) != 0 {
		t.Fatal("buffer not empty after flush")
	}
}
