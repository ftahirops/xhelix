package main

import (
	"context"

	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/sensors"
)

type sensorStub struct{ h sensors.Health }

func (s sensorStub) Name() string                                    { return "stub" }
func (s sensorStub) Start(context.Context, chan<- model.Event) error { return nil }
func (s sensorStub) Stop(context.Context) error                      { return nil }
func (s sensorStub) Health() sensors.Health                          { return s.h }
func (s sensorStub) sensors() []sensors.Sensor                       { return []sensors.Sensor{s} }

func sensorHealth(kHigh, kLow, cHigh, cLow, fork uint64, attached, lossKnown bool) sensors.Health {
	h := sensors.Health{Healthy: true, DropKernelHigh: kHigh, DropKernelLow: kLow, DropConsumerHigh: cHigh, DropConsumerLow: cLow, DropForkRateLimited: fork, KernelLossKnown: lossKnown}
	if attached {
		h.AttachedPrograms = 4
	}
	return h
}
