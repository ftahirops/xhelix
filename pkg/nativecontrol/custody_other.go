//go:build !linux

package nativecontrol

import "fmt"

func openCustody(string, string) (custody, error) {
	return nil, fmt.Errorf("native authority requires Linux")
}
func openSessionCustody(string, string) (sessionCustody, error) {
	return nil, fmt.Errorf("native authority requires Linux")
}
func readPrivateArtifact(string, int64) ([]byte, error) {
	return nil, fmt.Errorf("native authority artifacts require Linux")
}
