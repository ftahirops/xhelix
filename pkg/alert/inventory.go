package alert

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"time"

	"github.com/oklog/ulid/v2"
	"github.com/xhelix/xhelix/pkg/budget"
	"github.com/xhelix/xhelix/pkg/model"
)

const (
	busQueueItemsResource  = "alert.bus.queue_items"
	ringEntriesResource    = "alert.ring.entries"
	maxInventoryQueueCap   = 1 << 16
	maxInventorySinks      = 1024
	alertPayloadOverhead   = int64(512)
	maxInventoryAlertBytes = int64(1 << 20)
)

func registerAlertInventoryCeiling(inventory *budget.Inventory, name, unit string, limit uint64) error {
	if err := inventory.RegisterCeiling(name, unit, limit); err != nil {
		return fmt.Errorf("register alert inventory resource %q: %w", name, err)
	}
	return nil
}

func estimateAlertPayloadBytes(a model.Alert) (int64, error) {
	tally := &alertSizeTally{seen: make(map[uintptr]struct{})}
	if err := tally.add(reflect.ValueOf(a), false, 0); err != nil {
		return 0, fmt.Errorf("alert payload exceeds bounded inventory estimate: %w", err)
	}
	return tally.bytes + alertPayloadOverhead, nil
}

type alertSizeTally struct {
	bytes int64
	seen  map[uintptr]struct{}
}

var (
	timeValueType  = reflect.TypeOf(time.Time{})
	ulidValueType  = reflect.TypeOf(ulid.ULID{})
	rawMessageType = reflect.TypeOf(json.RawMessage(nil))
)

func (t *alertSizeTally) add(v reflect.Value, raw bool, depth int) error {
	if !v.IsValid() {
		return nil
	}
	if depth > 32 {
		return errors.New("payload nesting exceeds depth limit")
	}
	if raw && (v.Type() == timeValueType || v.Type() == ulidValueType || v.Type() == rawMessageType) {
		return t.addScalar(v)
	}
	if raw && implementsAlertMarshaler(v.Type()) {
		return errors.New("custom marshalers in raw payload are not safely estimable")
	}
	switch v.Kind() {
	case reflect.Interface:
		if !v.IsNil() {
			return t.add(v.Elem(), raw, depth+1)
		}
	case reflect.Pointer:
		if v.IsNil() {
			break
		}
		ptr := v.Pointer()
		if _, ok := t.seen[ptr]; ok {
			break
		}
		t.seen[ptr] = struct{}{}
		t.addBytes(int64(v.Type().Size()))
		return t.add(v.Elem(), raw, depth+1)
	case reflect.String:
		t.addBytes(int64(v.Len())*6 + 16)
	case reflect.Map:
		if v.IsNil() {
			break
		}
		if int64(v.Len()) > maxInventoryAlertBytes/96 {
			return errors.New("map entry count exceeds limit")
		}
		t.addBytes(128 + int64(v.Len())*96)
		iter := v.MapRange()
		for iter.Next() {
			if err := t.add(iter.Key(), raw, depth+1); err != nil {
				return err
			}
			if err := t.add(iter.Value(), raw, depth+1); err != nil {
				return err
			}
		}
	case reflect.Slice:
		if v.IsNil() {
			break
		}
		if int64(v.Len()) > maxInventoryAlertBytes/8 {
			return errors.New("slice length exceeds limit")
		}
		t.addBytes(int64(v.Type().Size()) + int64(v.Len())*16)
		for i := 0; i < v.Len(); i++ {
			if err := t.add(v.Index(i), raw, depth+1); err != nil {
				return err
			}
		}
	case reflect.Array:
		t.addBytes(int64(v.Type().Size()))
		for i := 0; i < v.Len(); i++ {
			if err := t.add(v.Index(i), raw, depth+1); err != nil {
				return err
			}
		}
	case reflect.Struct:
		if v.Type() == timeValueType || v.Type() == ulidValueType {
			t.addBytes(int64(v.Type().Size()) + 64)
			break
		}
		t.addBytes(int64(v.Type().Size()))
		for i := 0; i < v.NumField(); i++ {
			fieldType := v.Type().Field(i)
			if fieldType.PkgPath != "" {
				continue
			}
			t.addBytes(int64(len(fieldType.Name))*6 + 8)
			fieldRaw := raw || (v.Type() == reflect.TypeOf(model.Event{}) && fieldType.Name == "Raw")
			if err := t.add(v.Field(i), fieldRaw, depth+1); err != nil {
				return err
			}
		}
	case reflect.Bool, reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64,
		reflect.Float32, reflect.Float64:
		t.addBytes(24)
	default:
		return fmt.Errorf("unsupported payload kind %s", v.Kind())
	}
	if t.bytes > maxInventoryAlertBytes {
		return errors.New("alert payload exceeds one MiB admission limit")
	}
	return nil
}

func (t *alertSizeTally) addScalar(v reflect.Value) error {
	if v.Kind() == reflect.Slice && v.Type().Elem().Kind() == reflect.Uint8 {
		t.addBytes(int64(v.Len())*2 + int64(v.Type().Size()))
		return nil
	}
	if v.Type() == timeValueType || v.Type() == ulidValueType {
		t.addBytes(int64(v.Type().Size()) + 64)
		return nil
	}
	return t.add(v, false, 0)
}

func (t *alertSizeTally) addBytes(n int64) {
	if n < 0 || t.bytes > maxInventoryAlertBytes || n > maxInventoryAlertBytes-t.bytes {
		t.bytes = maxInventoryAlertBytes + 1
		return
	}
	t.bytes += n
}

func implementsAlertMarshaler(typ reflect.Type) bool {
	textType := reflect.TypeOf((*interface{ MarshalText() ([]byte, error) })(nil)).Elem()
	jsonType := reflect.TypeOf((*interface{ MarshalJSON() ([]byte, error) })(nil)).Elem()
	if typ.Implements(textType) || typ.Implements(jsonType) {
		return true
	}
	return typ.Kind() != reflect.Pointer && (reflect.PointerTo(typ).Implements(textType) || reflect.PointerTo(typ).Implements(jsonType))
}

func alertInventoryAmounts(bytes int64, items uint64, resource string) map[string]uint64 {
	a := make(map[string]uint64, 2)
	if bytes > 0 {
		a[budget.EngineEstimatedBytesResource] = uint64(bytes)
	}
	if items > 0 {
		a[resource] = items
	}
	return a
}

func adjustAlertInventory(inventory *budget.Inventory, oldBytes int64, oldItems uint64, newBytes int64, newItems uint64, resource string) error {
	if inventory == nil {
		return nil
	}
	if newBytes < 0 || oldBytes < 0 {
		return errors.New("negative alert inventory byte accounting")
	}
	return inventory.Adjust(alertInventoryAmounts(oldBytes, oldItems, resource), alertInventoryAmounts(newBytes, newItems, resource))
}

func snapshotAlertTags(a model.Alert) model.Alert {
	if a.Event.Tags != nil {
		copyTags := make(map[string]string, len(a.Event.Tags))
		for k, v := range a.Event.Tags {
			copyTags[k] = v
		}
		a.Event.Tags = copyTags
	}
	return a
}

// snapshotAlert detaches all caller-owned mutable evidence retained by an
// inventory-backed asynchronous queue. Event.Snapshot stores Raw as JSON bytes
// so numeric values are not rounded by an interface round-trip.
func snapshotAlert(a model.Alert) (model.Alert, error) {
	event, err := a.Event.Snapshot()
	if err != nil {
		return model.Alert{}, err
	}
	a.Event = event
	if a.EvidenceIDs != nil {
		a.EvidenceIDs = append(a.EvidenceIDs[:0:0], a.EvidenceIDs...)
	}
	return a, nil
}
