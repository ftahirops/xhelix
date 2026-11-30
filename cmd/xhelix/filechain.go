package main

import (
	"sync/atomic"

	"github.com/xhelix/xhelix/pkg/config"
	"github.com/xhelix/xhelix/pkg/filechain"
	"github.com/xhelix/xhelix/pkg/pipeline"
	"github.com/xhelix/xhelix/sensors"
)

// fileChainConfig carries sensors.filechain to dispatch(); written once during
// startup before the pipeline is built.
var fileChainConfig atomic.Pointer[config.FileChainConfig]

// newFileChainEngine builds the P2b-G userspace engine, or nil when disabled.
func newFileChainEngine() *filechain.Engine {
	c := fileChainConfig.Load()
	if c == nil || !c.Enabled {
		return nil
	}
	return filechain.New(filechain.Config{MaxAge: c.FileChainMaxAge(), MaxHops: c.MaxHops,
		BenignWriterExes: c.BenignWriterExes, ReaderExes: c.ReaderExes, MergeOnRead: c.MergeOnRead, HostPIDNS: filechain.HostPIDNS()})
}

// fileChainKernelHealth reports the kernel written-map state and the loss
// counters shown beside filechain.stats; nil when the eBPF sensor is not running.
func fileChainKernelHealth() (*sensors.FileChainHealth, pipeline.FileChainLoss) {
	sp := fcgiKernelHealth.Load()
	if sp == nil || *sp == nil {
		return nil, pipeline.FileChainLoss{}
	}
	h := (*sp).Health()
	return h.FileChain, pipeline.FileChainLoss{DropKernel: h.DropKernel, DropRingbuf: h.DropRingbuf,
		DropConsumerFull: h.DropConsumerFull, DropDecode: h.DropDecode}
}
