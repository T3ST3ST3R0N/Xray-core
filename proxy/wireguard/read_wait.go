package wireguard

func (b *blockup) ReadWaiter() func() {
	if t, ok := b.Device.(interface{ ReadWaiter() func() }); ok {
		return t.ReadWaiter()
	}
	return nil
}

func (tun *netTun) ReadWaiter() func() {
	return func() {
		select {
		case tun.pending = <-tun.packets:
		case <-tun.closed:
		}
	}
}
