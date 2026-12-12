//go:build !linux

package device

import (
	"github.com/local/wireguard-awg/conn"
	"github.com/local/wireguard-awg/rwcancel"
)

func (device *Device) startRouteListener(_ conn.Bind) (*rwcancel.RWCancel, error) {
	return nil, nil
}
