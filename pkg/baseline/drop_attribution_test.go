package baseline

import (
	"fmt"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
)

// A flood of distinct destinations from one binary overflows that binary's own
// window. The loss is global in Stats.DroppedFeatures; it must also be
// attributed to the profile that lost it, so the operator (and the telemetry
// alarm) can see that the benign binary next to it lost nothing.
func TestFeatureLossAttributedToProfile(t *testing.T) {
	now := time.Now().UTC()
	a := NewAggregator(Config{MaxKeysPerWindow: 8, MaxWindows: 16, MaxBytes: 1 << 20})
	for i := 0; i < 200; i++ {
		a.Observe(model.Event{Image: "flooder", Sensor: "ebpf.net", Time: now, Tags: map[string]string{"dst_ip": fmt.Sprintf("203.0.113.%d", i%250+1), "dst_port": fmt.Sprint(1000 + i), "protocol": "tcp"}})
	}
	for i := 0; i < 3; i++ {
		a.Observe(model.Event{Image: "benign", Sensor: "ebpf.net", Time: now, Tags: map[string]string{"dst_ip": "198.51.100.1", "dst_port": "443", "protocol": "tcp"}})
	}
	st := a.Stats()
	if st.DroppedFeatures == 0 {
		t.Fatal("test setup: nothing was dropped")
	}
	if st.DroppedByProfile["flooder"] == 0 {
		t.Fatalf("loss not attributed to the flooding profile: %+v", st.DroppedByProfile)
	}
	if st.DroppedByProfile["benign"] != 0 {
		t.Fatalf("benign profile charged with loss: %+v", st.DroppedByProfile)
	}
	var sum uint64
	for _, n := range st.DroppedByProfile {
		sum += n
	}
	if sum != st.DroppedFeatures {
		t.Fatalf("attributed %d of %d dropped features", sum, st.DroppedFeatures)
	}
}
