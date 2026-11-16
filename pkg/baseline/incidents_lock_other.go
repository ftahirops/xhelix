//go:build !linux

package baseline

import "fmt"

func lockIncidentStore(string) (func(), error) {
	return nil, fmt.Errorf("durable incident mutations require Linux")
}

func lockBehaviorStore(string, string) (func(), error) {
	return nil, fmt.Errorf("durable behavior mutations require Linux")
}
