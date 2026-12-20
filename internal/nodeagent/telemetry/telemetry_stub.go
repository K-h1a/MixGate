//go:build !linux

package telemetry

import "time"

type Snapshot struct {
	CPUUsage       float64
	RAMUsage       float64
	DiskUsage      float64
	NetRxRate      int64
	NetTxRate      int64
	UptimeSec      int64
	TCPConnections int
	UDPConnections int
}

type Collector struct {
	startedAt time.Time
}

func NewCollector() *Collector {
	return &Collector{startedAt: time.Now()}
}

func (c *Collector) Sample() Snapshot {
	return Snapshot{
		UptimeSec: int64(time.Since(c.startedAt).Seconds()),
	}
}
