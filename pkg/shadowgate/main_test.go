package shadowgate

import (
	"os"
	"testing"
)

func TestMain(m *testing.M) {
	fsyncEnabled = false // simulated soaks write hundreds of windows
	os.Exit(m.Run())
}
