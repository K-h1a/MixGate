//go:build !linux

package wg

func NewDefaultPBRDriver() PBRDriver {
	return NewMemoryPBRDriver()
}
