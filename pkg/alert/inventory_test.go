package alert

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/budget"
	"github.com/xhelix/xhelix/pkg/model"
)

func inventoryAlert(reason string) model.Alert {
	a := model.Alert{Event: model.NewEvent("test", model.SeverityHigh), RuleID: "test.rule", Reason: reason}
	a.Event.Tags["app"] = "api"
	return a
}

func TestInventoryBusReservesThroughSinkDeliveryAndReleases(t *testing.T) {
	inv := budget.NewInventory(8)
	sink := &inventoryGateSink{entered: make(chan struct{}, 1), release: make(chan struct{})}
	b, err := NewBusWithInventory([]model.Sink{sink}, 2, nil, inv)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go b.Run(ctx)
	a := inventoryAlert("retained while sink is active")
	want, err := estimateAlertPayloadBytes(snapshotAlertTags(a))
	if err != nil {
		t.Fatal(err)
	}
	if !b.Send(a) {
		t.Fatal("alert was not accepted")
	}
	select {
	case <-sink.entered:
	case <-time.After(time.Second):
		t.Fatal("sink did not begin delivery")
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		b.inventoryMu.Lock()
		bytes, items := b.inventoryBytes, b.inventoryItems
		b.inventoryMu.Unlock()
		if bytes == want && items == 1 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	b.inventoryMu.Lock()
	bytes, items := b.inventoryBytes, b.inventoryItems
	b.inventoryMu.Unlock()
	if bytes != want || items != 1 {
		t.Fatalf("in-flight sink payload charge=(%d,%d), want=(%d,1)", bytes, items, want)
	}
	close(sink.release)
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), time.Second)
	defer shutdownCancel()
	if err := b.Shutdown(shutdownCtx); err != nil {
		t.Fatal(err)
	}
	assertAlertInventoryZero(t, inv, budget.EngineEstimatedBytesResource, busQueueItemsResource)
}

func TestInventoryBusRejectionIsVisibleAndDoesNotBlock(t *testing.T) {
	a := inventoryAlert("one queue payload")
	cost, err := estimateAlertPayloadBytes(snapshotAlertTags(a))
	if err != nil {
		t.Fatal(err)
	}
	inv := budget.NewInventory(8)
	if err := inv.RegisterCeiling(budget.EngineEstimatedBytesResource, "bytes", uint64(cost)); err != nil {
		t.Fatal(err)
	}
	b, err := NewBusWithInventory(nil, 2, nil, inv)
	if err != nil {
		t.Fatal(err)
	}
	if !b.Send(a) {
		t.Fatal("first alert should fit")
	}
	if b.Send(a) {
		t.Fatal("second alert exceeded shared queue budget")
	}
	stats := b.Stats()
	if stats.Dropped != 1 || stats.InventoryRejected != 1 || !stats.InventoryDegraded || stats.QueueDepth != 1 {
		t.Fatalf("budget rejection was not visible: %+v", stats)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := b.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	assertAlertInventoryZero(t, inv, budget.EngineEstimatedBytesResource, busQueueItemsResource)
}

func TestInventoryAlertPreflightRejectsOversizedAndCustomRawBeforeCopy(t *testing.T) {
	inv := budget.NewInventory(8)
	b, err := NewBusWithInventory(nil, 2, nil, inv)
	if err != nil {
		t.Fatal(err)
	}
	oversized := inventoryAlert("")
	oversized.Event.Tags["large"] = strings.Repeat("x", int(maxInventoryAlertBytes))
	if b.Send(oversized) {
		t.Fatal("oversized payload was accepted")
	}
	called := &atomic.Bool{}
	custom := inventoryAlert("")
	custom.Event.Raw = &inventoryCustomRaw{called: called}
	if b.Send(custom) {
		t.Fatal("arbitrary raw marshaler payload was accepted")
	}
	if called.Load() {
		t.Fatal("custom marshaler ran before bounded inventory preflight")
	}
	stats := b.Stats()
	if stats.Dropped != 2 || stats.InventoryRejected != 2 || !stats.InventoryDegraded || stats.QueueDepth != 0 {
		t.Fatalf("preflight rejection was not visible: %+v", stats)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := b.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	assertAlertInventoryZero(t, inv, budget.EngineEstimatedBytesResource, busQueueItemsResource)
}

func TestInventoryRingAccountsReplacementPressureAndClose(t *testing.T) {
	first := inventoryAlert("first")
	second := inventoryAlert("second")
	third := inventoryAlert("third is larger than the reserved remainder")
	firstBytes, _ := estimateAlertPayloadBytes(first)
	secondBytes, _ := estimateAlertPayloadBytes(second)
	thirdBytes, _ := estimateAlertPayloadBytes(third)
	if thirdBytes <= firstBytes {
		t.Fatal("test replacement must exceed the oldest retained entry")
	}
	limit := uint64(firstBytes + secondBytes)
	inv := budget.NewInventory(8)
	if err := inv.RegisterCeiling(budget.EngineEstimatedBytesResource, "bytes", limit); err != nil {
		t.Fatal(err)
	}
	ring, err := NewRingSinkWithInventory(2, inv)
	if err != nil {
		t.Fatal(err)
	}
	if err := ring.Send(context.Background(), first); err != nil {
		t.Fatal(err)
	}
	if err := ring.Send(context.Background(), second); err != nil {
		t.Fatal(err)
	}
	if err := ring.Send(context.Background(), third); err == nil {
		t.Fatal("larger replacement unexpectedly exceeded ring budget")
	}
	stats := ring.Stats()
	if stats.Retained != 2 || stats.InventoryRejected != 1 || !stats.Degraded {
		t.Fatalf("ring pressure did not preserve old entries/report loss: %+v", stats)
	}
	var want int64
	for _, retained := range ring.Snapshot() {
		cost, err := estimateAlertPayloadBytes(retained)
		if err != nil {
			t.Fatal(err)
		}
		want += cost
	}
	if ring.inventoryBytes != want || inventoryUsed(t, inv, budget.EngineEstimatedBytesResource) != uint64(want) {
		t.Fatalf("ring replacement accounting=%d shared=%d want=%d", ring.inventoryBytes, inventoryUsed(t, inv, budget.EngineEstimatedBytesResource), want)
	}
	if err := ring.Close(); err != nil {
		t.Fatal(err)
	}
	assertAlertInventoryZero(t, inv, budget.EngineEstimatedBytesResource, ringEntriesResource)
}

type inventoryGateSink struct {
	entered chan struct{}
	release chan struct{}
}

type inventoryCustomRaw struct{ called *atomic.Bool }

func (r *inventoryCustomRaw) MarshalJSON() ([]byte, error) {
	r.called.Store(true)
	return []byte(`"small"`), nil
}

func (s *inventoryGateSink) Name() string { return "inventory-gate" }
func (s *inventoryGateSink) Send(context.Context, model.Alert) error {
	s.entered <- struct{}{}
	<-s.release
	return nil
}
func (s *inventoryGateSink) Close() error { return nil }

func inventoryUsed(t *testing.T, inv *budget.Inventory, name string) uint64 {
	t.Helper()
	for _, resource := range inv.Snapshot() {
		if resource.Name == name {
			return resource.Used
		}
	}
	t.Fatalf("inventory resource %q not registered", name)
	return 0
}

func assertAlertInventoryZero(t *testing.T, inv *budget.Inventory, resources ...string) {
	t.Helper()
	for _, name := range resources {
		if used := inventoryUsed(t, inv, name); used != 0 {
			t.Fatalf("resource %q retained %d units after drain/close", name, used)
		}
	}
}
