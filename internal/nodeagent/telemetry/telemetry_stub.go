//go:build !linux

package telemetry

type Snapshot struct {
	CPUUsage  float64
	RAMUsage  float64
	DiskUsage float64
	NetRxRate int64
	NetTxRate int64
}

type Collector struct{}

func NewCollector() *Collector {
	return &Collector{}
}

func (c *Collector) Sample() Snapshot {
	return Snapshot{}
}
