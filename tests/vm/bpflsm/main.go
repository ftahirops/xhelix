//go:build xhelix_vm

// vm-bpflsm is a disposable-guest-only integration fixture. It loads and
// attaches the real BPF-LSM object only after the init script validates PID 1
// and the explicit VM token.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"github.com/xhelix/xhelix/pkg/bpflsm"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "VM BPF-LSM fixture:", err)
		os.Exit(1)
	}
	fmt.Println("XHELIX_VM_BPFLSM_RESULT=PASS")
}

func run() error {
	active, err := bpflsm.Probe()
	if err != nil {
		return err
	}
	if hasArg("--expect-disabled") {
		if active {
			return errors.New("fixture requested BPF-LSM disabled, but it is active")
		}
		_, err := bpflsm.Apply("/usr/lib/xhelix/xhelix-lsm.o", bpflsm.ModeEnforce, slog.New(slog.NewTextHandler(os.Stderr, nil)))
		if err == nil || !strings.Contains(err.Error(), "BPF-LSM is not in the active LSM chain") {
			return fmt.Errorf("disabled kernel did not report unavailable enforcement: %v", err)
		}
		return nil
	}
	if !active {
		return errors.New("BPF-LSM is absent from guest LSM chain")
	}
	obj := "/usr/lib/xhelix/xhelix-lsm.o"
	preview, err := bpflsm.Apply(obj, bpflsm.ModeLoad, slog.New(slog.NewTextHandler(os.Stderr, nil)))
	if err != nil {
		return fmt.Errorf("load-only: %w", err)
	}
	if st := preview.Status(); !st.Exec.Loaded || st.Exec.Attached || st.SocketConnect.Attached {
		return fmt.Errorf("load-only status lied: %+v", st)
	}
	if err := preview.Close(); err != nil {
		return fmt.Errorf("close load-only object: %w", err)
	}
	loader, err := bpflsm.Apply(obj, bpflsm.ModeEnforce, slog.New(slog.NewTextHandler(os.Stderr, nil)))
	if err != nil {
		return fmt.Errorf("enforce attach: %w", err)
	}
	falsePath := "/bin/false"
	if err := loader.DenyPath(falsePath); err != nil {
		loader.Close()
		return fmt.Errorf("seed exec deny: %w", err)
	}
	if err := loader.DenyIP("127.0.0.2"); err != nil {
		loader.Close()
		return fmt.Errorf("seed IPv4 deny: %w", err)
	}
	if err := loader.DenyIP("2001:db8::dead"); err != nil {
		loader.Close()
		return fmt.Errorf("seed IPv6 deny: %w", err)
	}
	st := loader.Status()
	if !st.Exec.Loaded || !st.Exec.Attached {
		return fmt.Errorf("exec hook did not attach: %+v", st.Exec)
	}
	if !st.SocketConnect.Loaded || !st.SocketConnect.Attached {
		return fmt.Errorf("socket hook did not attach: %+v", st.SocketConnect)
	}
	if err := exec.Command("/bin/true").Run(); err != nil {
		return fmt.Errorf("allowed exec failed: %w", err)
	}
	err = exec.Command(falsePath).Run()
	if !errors.Is(err, syscall.EPERM) {
		return fmt.Errorf("denied exec did not fail synchronously with EPERM: %v", err)
	}
	if err := exerciseSocketDenial(); err != nil {
		return err
	}
	if err := exerciseIPv6SocketDenial(); err != nil {
		return err
	}
	st = loader.Status()
	if !st.CountersKnown || st.Counters.ExecDenied == 0 || st.Counters.SocketDenied < 2 || st.Counters.SocketAllowed < 2 {
		return fmt.Errorf("kernel enforcement outcomes missing or incorrect: %+v", st.Counters)
	}
	if err := loader.Close(); err != nil {
		return fmt.Errorf("close enforcement links: %w", err)
	}
	// Recreate the loader as a daemon restart would, require a fresh deny, and
	// close the second set of links before checking rollback again.
	restarted, err := bpflsm.Apply(obj, bpflsm.ModeEnforce, slog.New(slog.NewTextHandler(os.Stderr, nil)))
	if err != nil {
		return fmt.Errorf("re-attach after clean close: %w", err)
	}
	if err := restarted.DenyPath(falsePath); err != nil {
		_ = restarted.Close()
		return fmt.Errorf("seed deny after re-attach: %w", err)
	}
	err = exec.Command(falsePath).Run()
	if !errors.Is(err, syscall.EPERM) {
		_ = restarted.Close()
		return fmt.Errorf("deny did not survive fresh attach: %v", err)
	}
	if err := restarted.Close(); err != nil {
		return fmt.Errorf("close restarted enforcement links: %w", err)
	}
	// /bin/false exits 1 when executed. We require that it is no longer denied
	// with EPERM, which proves closing the LSM link rolled enforcement back.
	err = exec.Command(falsePath).Run()
	if errors.Is(err, syscall.EPERM) {
		return errors.New("exec deny remained active after link close")
	}
	if _, ok := err.(*exec.ExitError); !ok {
		return fmt.Errorf("post-close executable did not run normally: %v", err)
	}
	return nil
}

func hasArg(want string) bool {
	for _, arg := range os.Args[1:] {
		if arg == want {
			return true
		}
	}
	return false
}

func exerciseSocketDenial() error {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer listener.Close()
	accepted := make(chan error, 1)
	go func() {
		c, e := listener.Accept()
		if e == nil {
			_ = c.Close()
		}
		accepted <- e
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp4", listener.Addr().String())
	if err != nil {
		return fmt.Errorf("allowed IPv4 connect failed: %w", err)
	}
	_ = conn.Close()
	if err := <-accepted; err != nil {
		return fmt.Errorf("allowed listener accept failed: %w", err)
	}
	denied, err := (&net.Dialer{}).DialContext(ctx, "tcp4", "127.0.0.2:9")
	if denied != nil {
		_ = denied.Close()
	}
	if !errors.Is(err, syscall.EPERM) {
		return fmt.Errorf("denied IPv4 connect did not fail synchronously with EPERM: %v", err)
	}
	return nil
}

func exerciseIPv6SocketDenial() error {
	listener, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		return fmt.Errorf("IPv6 loopback listener unavailable in qualification guest: %w", err)
	}
	defer listener.Close()
	accepted := make(chan error, 1)
	go func() {
		c, e := listener.Accept()
		if e == nil {
			_ = c.Close()
		}
		accepted <- e
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp6", listener.Addr().String())
	if err != nil {
		return fmt.Errorf("allowed IPv6 connect failed: %w", err)
	}
	_ = conn.Close()
	if err := <-accepted; err != nil {
		return fmt.Errorf("allowed IPv6 listener accept failed: %w", err)
	}
	denied, err := (&net.Dialer{}).DialContext(ctx, "tcp6", "[2001:db8::dead]:9")
	if denied != nil {
		_ = denied.Close()
	}
	if !errors.Is(err, syscall.EPERM) {
		return fmt.Errorf("denied IPv6 connect did not fail synchronously with EPERM: %v", err)
	}
	return nil
}
