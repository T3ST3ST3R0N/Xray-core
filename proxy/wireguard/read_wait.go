package wireguard

func (b *blockup) ReadWaiter() func() {
	if t, ok := b.Device.(interface{ ReadWaiter() func() }); ok {
		return t.ReadWaiter()
	}
	return nil
}

func (tun *netTun) ReadWaiter() func() {
	return func() {
		if tun.pending != nil {
			return // the last batch was full before the segment was
		}
		select {
		case tun.pending = <-tun.packets:
		case <-tun.closed:
		}
	}
}

func (b *blockup) CanCoalesceWrites() bool {
	t, ok := b.Device.(interface{ CanCoalesceWrites() bool })
	return ok && t.CanCoalesceWrites()
}
