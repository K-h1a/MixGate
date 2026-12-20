//go:build linux

package telemetry

import (
	"bufio"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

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
	mu           sync.Mutex
	prevCPUIdle  uint64
	prevCPUTotal uint64
	prevNetRx    uint64
	prevNetTx    uint64
	prevSampleAt time.Time
}

func NewCollector() *Collector {
	return &Collector{}
}

func (c *Collector) Sample() Snapshot {
	c.mu.Lock()
	defer c.mu.Unlock()

	now := time.Now()
	snap := Snapshot{
		CPUUsage:       c.readCPU(),
		RAMUsage:       readRAM(),
		DiskUsage:      readDisk("/"),
		UptimeSec:      readUptimeSec(),
		TCPConnections: readProcNetTCPCount("/proc/net/tcp") + readProcNetTCPCount("/proc/net/tcp6"),
		UDPConnections: readProcNetUDPCount("/proc/net/udp") + readProcNetUDPCount("/proc/net/udp6"),
	}

	rx, tx := readNetBytes()
	if !c.prevSampleAt.IsZero() {
		dt := now.Sub(c.prevSampleAt).Seconds()
		if dt > 0 {
			if rx >= c.prevNetRx {
				snap.NetRxRate = int64(float64(rx-c.prevNetRx) / dt)
			}
			if tx >= c.prevNetTx {
				snap.NetTxRate = int64(float64(tx-c.prevNetTx) / dt)
			}
		}
	}
	c.prevNetRx = rx
	c.prevNetTx = tx
	c.prevSampleAt = now
	return snap
}

func (c *Collector) readCPU() float64 {
	f, err := os.Open("/proc/stat")
	if err != nil {
		return 0
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	if !scanner.Scan() {
		return 0
	}
	fields := strings.Fields(scanner.Text())
	if len(fields) < 5 || fields[0] != "cpu" {
		return 0
	}
	var total, idle uint64
	for i := 1; i < len(fields); i++ {
		val, err := strconv.ParseUint(fields[i], 10, 64)
		if err != nil {
			continue
		}
		total += val
		if i == 4 || i == 5 {
			idle += val
		}
	}
	if c.prevCPUTotal == 0 {
		c.prevCPUTotal = total
		c.prevCPUIdle = idle
		return 0
	}
	deltaTotal := total - c.prevCPUTotal
	deltaIdle := idle - c.prevCPUIdle
	c.prevCPUTotal = total
	c.prevCPUIdle = idle
	if deltaTotal == 0 {
		return 0
	}
	return float64(deltaTotal-deltaIdle) / float64(deltaTotal) * 100.0
}

func readRAM() float64 {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return 0
	}
	defer f.Close()

	var total, available uint64
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "MemTotal:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				total, _ = strconv.ParseUint(fields[1], 10, 64)
			}
		} else if strings.HasPrefix(line, "MemAvailable:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				available, _ = strconv.ParseUint(fields[1], 10, 64)
			}
		}
	}
	if total == 0 {
		return 0
	}
	used := total - available
	return float64(used) / float64(total) * 100.0
}

func readDisk(path string) float64 {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0
	}
	total := st.Blocks * uint64(st.Bsize)
	free := st.Bavail * uint64(st.Bsize)
	if total == 0 {
		return 0
	}
	return float64(total-free) / float64(total) * 100.0
}

func readNetBytes() (uint64, uint64) {
	f, err := os.Open("/proc/net/dev")
	if err != nil {
		return 0, 0
	}
	defer f.Close()

	var totalRx, totalTx uint64
	scanner := bufio.NewScanner(f)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		if lineNo <= 2 {
			continue
		}
		line := strings.TrimSpace(scanner.Text())
		iface, rest, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		iface = strings.TrimSpace(iface)
		if iface == "lo" {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) < 10 {
			continue
		}
		rx, _ := strconv.ParseUint(fields[0], 10, 64)
		tx, _ := strconv.ParseUint(fields[8], 10, 64)
		totalRx += rx
		totalTx += tx
	}
	return totalRx, totalTx
}

func readUptimeSec() int64 {
	raw, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0
	}
	fields := strings.Fields(string(raw))
	if len(fields) == 0 {
		return 0
	}
	sec, err := strconv.ParseFloat(fields[0], 64)
	if err != nil || sec < 0 {
		return 0
	}
	return int64(sec)
}

func readProcNetTCPCount(path string) int {
	f, err := os.Open(path)
	if err != nil {
		return 0
	}
	defer f.Close()
	count := 0
	scanner := bufio.NewScanner(f)
	first := true
	for scanner.Scan() {
		if first {
			first = false
			continue
		}
		fields := strings.Fields(scanner.Text())
		if len(fields) < 4 {
			continue
		}
		if strings.EqualFold(fields[3], "01") {
			count++
		}
	}
	return count
}

func readProcNetUDPCount(path string) int {
	f, err := os.Open(path)
	if err != nil {
		return 0
	}
	defer f.Close()
	count := 0
	scanner := bufio.NewScanner(f)
	first := true
	for scanner.Scan() {
		if first {
			first = false
			continue
		}
		fields := strings.Fields(scanner.Text())
		if len(fields) < 4 {
			continue
		}
		count++
	}
	return count
}
