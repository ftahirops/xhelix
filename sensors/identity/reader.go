package identity

import (
	"context"
	"os"
)

// The cancellation callback owns closing the reader during a blocked read;
// joining it prevents an old callback from outliving a completed generation.
func tailOwnedFile(ctx context.Context, f *os.File, read func()) {
	closed := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { _ = f.Close(); close(closed) })
	defer func() {
		if !stop() {
			<-closed
		}
		_ = f.Close()
	}()
	read()
}
