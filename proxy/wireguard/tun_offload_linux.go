package wireguard

import (
	"os"

	"github.com/xtls/xray-core/third_party/wireguard/tun"
	"golang.org/x/sys/unix"
)

func openKernelTUN(name string, mtu int) (tun.Device, error) {
	ifr, err := unix.NewIfreq(name)
	if err != nil {
		return nil, err
	}
	flags := uint16(unix.IFF_VNET_HDR)
	for {
		fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if err != nil {
			return nil, err
		}
		ifr.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI | flags)
		err = unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr)
		if err == nil && flags != 0 {
			// NativeTun requires all three offloads when it sees IFF_VNET_HDR.
			err = unix.IoctlSetInt(fd, unix.TUNSETOFFLOAD, unix.TUN_F_CSUM|unix.TUN_F_TSO4|unix.TUN_F_TSO6)
		}
		if err != nil {
			unix.Close(fd)
			if flags != 0 && (err == unix.EINVAL || err == unix.EOPNOTSUPP || err == unix.ENOTTY) {
				flags = 0
				continue
			}
			return nil, err
		}
		file := os.NewFile(uintptr(fd), "/dev/net/tun")
		dev, err := tun.CreateTUNFromFile(file, mtu)
		if err != nil {
			file.Close()
		}
		return dev, err
	}
}
