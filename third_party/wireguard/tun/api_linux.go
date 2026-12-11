package tun

import "golang.zx2c4.com/wireguard/tun"

type (
	Device = tun.Device
	Event  = tun.Event
)

const (
	EventUp        = tun.EventUp
	EventDown      = tun.EventDown
	EventMTUUpdate = tun.EventMTUUpdate
)

var ErrTooManySegments = tun.ErrTooManySegments
