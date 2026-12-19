package tun

import (
	"math/rand/v2"
	"sort"
	"time"
)

const (
	// bbrWindow is the most that is sent before it is acknowledged
	bbrWindow = 4 << 20
	// bbrGrow is how much faster than what arrives it is sent at first: it doubles every round trip
	bbrGrow = 2.885
	// bbrBurst is how long what is sent at once takes. Timers are not more exact than that
	bbrBurst = time.Millisecond
	// bbrRounds is how many round trips the most that arrived is believed at least, and twice that at most
	bbrRounds = 8
	// the shortest round trip is believed for bbrShortest. When it was not seen again by then, less is sent
	// for bbrEmpty, for the queues on the way to get empty
	bbrShortest = 10 * time.Second
	bbrEmpty    = 200 * time.Millisecond
)

const (
	// bbrStart is until what arrives does not become more, bbrDrain until the queue that this made is gone
	bbrStart = iota
	bbrDrain
	bbrCruise
)

// bbrGains are how much faster than what arrives it is sent then, each for a round trip: whether the way takes more,
// and less after that, for what it did not take
var bbrGains = [8]float64{1.25, 0.75, 1, 1, 1, 1, 1, 1}

// bbrSegment is a segment that was sent: the sequence number after it, when that was, when the segment was sent that
// was the last to arrive by then, and how much had arrived and when. idle is set if the writer had nothing to send
type bbrSegment struct {
	end               uint32
	idle              bool
	at, before, since time.Duration
	arrived           uint64
}

// bbrResent is what was sent again from start to end, and when
type bbrResent struct {
	start, end uint32
	at         time.Duration
}

// bbr sends as fast as what is sent arrives, and at most twice at once what is on its way then (BBR, as the one of
// Linux). What is lost says nothing about how much the way takes, as long as it is not a lot, and how late something
// may come before it is lost is seen from what was sent after it (RACK, RFC 8985). Times count from tcpStarted
type bbr struct {
	// sent are the segments past sndUna, resent the parts of them that were sent again, both as they were sent
	sent   []bbrSegment
	resent []bbrResent
	// rack is the end of what was sent so long before something that arrived that it is lost if it did not
	rack uint32
	// late is how long that is: nothing until the other side got something twice, which was the last time at lateAt
	late, lateAt time.Duration
	// has is the sum of sndUna and what is sacked, arrived the sum of all that arrived, at arrivedAt the last of it,
	// which was sent at newest and took that long
	has                     uint32
	arrived                 uint64
	arrivedAt, newest, took time.Duration
	// idle is how much has to arrive for the writer not to be what held it back, wrote is when that was done
	idle  uint64
	wrote time.Duration
	// bw is the most that arrived in a second, in the last rounds and in those before. round is how much has to
	// arrive for a round trip to be over
	bw     [2]float64
	round  uint64
	rounds int
	// rtt is the shortest round trip, seen at rttAt. Less is sent until empty
	rtt, rttAt, empty time.Duration
	mode              int
	// full is the bw that was a quarter more than the one before, flat how many round trips it is not anymore
	full float64
	flat int
	// phase is which of bbrGains it is sent with since phaseAt
	phase   int
	phaseAt time.Duration
	// cwnd is the one from before a timeout
	cwnd uint32
	// next is when the next segment goes, wakeAt when timer looks at what can be sent and what is lost
	next, wakeAt time.Duration
	timer        *time.Timer
}

func (q *bbr) most() float64 {
	return max(q.bw[0], q.bw[1])
}

// pipe is how much is on its way when it is sent as fast as it arrives
func (q *bbr) pipe() float64 {
	return q.most() * max(q.rtt, bbrBurst).Seconds()
}

// rate is how many bytes are sent in a second. c.mu is held
func (c *tcpConn) rate() float64 {
	q := c.bbr
	// what is sent at the start, however little was written since
	bw, start := q.most(), float64(tcpStart*c.mss)/max(c.srtt, bbrBurst).Seconds()
	switch q.mode {
	case bbrStart:
		return bbrGrow * max(bw, start)
	case bbrDrain:
		bw /= bbrGrow
	case bbrCruise:
		bw *= bbrGains[q.phase]
	}
	return max(bw, start/4)
}

// burst is how much is sent at once: more where a round trip is short, as Linux does (tcp_tso_rtt_log).
// c.mu is held
func (c *tcpConn) burst() uint32 {
	near := int(tcpSegment) >> min(c.bbr.rtt/(bbrBurst/2), 16)
	return uint32(min(max(c.rate()*bbrBurst.Seconds()+float64(near), 2*float64(c.mss)), tcpSegment))
}

// early reports whether it is too early for the next segment, and goes on when it is not anymore. c.mu is held
func (c *tcpConn) early() bool {
	wait := c.bbr.next - time.Since(tcpStarted)
	if wait < bbrBurst {
		return false
	}
	c.wake(wait)
	return true
}

// wake looks after d at what can be sent and what is lost. c.mu is held
func (c *tcpConn) wake(d time.Duration) {
	q, now := c.bbr, time.Since(tcpStarted)
	// all connections at the same times, for what they send to go in one batch
	at := (now + d).Truncate(bbrBurst) + bbrBurst
	if q.wakeAt > now && q.wakeAt <= at {
		return
	}
	q.wakeAt, d = at, at-now
	if q.timer != nil {
		q.timer.Reset(d)
		return
	}
	q.timer = time.AfterFunc(d, func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		q.wakeAt = 0
		if c.err == nil {
			// as if the other side said the same again, with a FIN for it not to be counted in dupAcks
			c.acknowledge(segment{ack: c.sndUna, window: uint16(c.sndWnd >> c.sndShift), flags: tcpFin})
		}
	})
}

// pace is called when size bytes are sent. c.mu is held
func (c *tcpConn) pace(size uint32) time.Duration {
	q, now := c.bbr, time.Since(tcpStarted)
	// what was not sent because a timer was late is sent later
	q.next = max(q.next, now-2*bbrBurst) + time.Duration(float64(size)/c.rate()*float64(time.Second))
	return now
}

// departed is called when the size bytes before sndNxt are sent the first time. c.mu is held
func (c *tcpConn) departed(size uint32) {
	q, now := c.bbr, c.pace(size)
	if c.sndNxt-size == c.sndUna {
		// nothing was on its way
		q.has, q.arrivedAt, q.newest = c.sndUna, now, now
		c.lost, c.resent = c.sndUna, c.sndUna
	}
	q.sent = append(q.sent, bbrSegment{c.sndNxt, q.idle != 0, now, q.newest, q.arrivedAt, q.arrived})
}

// acknowledged takes what the other side has now, and sets cwnd. c.mu is held
func (c *tcpConn) acknowledged() {
	q, now := c.bbr, time.Since(tcpStarted)
	has, top := c.sndUna, c.sndUna
	for _, b := range c.sacked {
		has += b[1] - b[0]
		top = b[1]
	}
	acked := has - q.has
	if acked != 0 {
		q.has = has
		q.arrived += uint64(acked)
		q.arrivedAt = now
		if q.arrived > q.idle {
			q.idle = 0
		}
		// the segment that was sent last of what arrived
		n := sort.Search(len(q.sent), func(i int) bool { return int32(q.sent[i].end-top) >= 0 })
		if n < len(q.sent) && q.sent[n].at >= q.newest {
			c.sample(q.sent[n], now)
		}
		for len(q.sent) > 0 && int32(q.sent[0].end-c.sndUna) <= 0 {
			q.sent = q.sent[1:]
		}
		if len(q.sent) == 0 {
			q.sent = nil // what is idle keeps no room for them
		}
	}

	// what was sent before that is lost when it takes longer than that did, and late on top
	q.rack = c.sndUna
	if n := sort.Search(len(q.sent), func(i int) bool { return q.sent[i].at > min(q.newest, now-q.took-q.late) }); n > 0 {
		q.rack = q.sent[n-1].end
	}
	if int32(top-q.rack) > 0 {
		c.wake(max(q.late, bbrBurst))
	}
	if acked == 0 {
		return
	}

	if q.mode == bbrStart {
		missing, seq := uint32(0), c.sndUna
		for _, b := range c.sacked {
			if end := c.before(b[0]); int32(end-seq) > 0 {
				missing += end - seq
			}
			seq = b[1]
		}
		if missing > 16*uint32(c.mss) && missing > (top-c.sndUna)/4 {
			// that much is lost only where no room is left
			q.mode = bbrDrain
		}
	}
	pipe, flight := q.pipe(), float64(c.flight())
	if q.mode == bbrDrain && flight <= pipe {
		// not all connections at once try whether the way takes more
		q.mode, q.phase, q.phaseAt = bbrCruise, (2+rand.IntN(7))%len(bbrGains), now
	}
	if q.mode == bbrCruise {
		next := now-q.phaseAt > q.rtt
		switch gain := bbrGains[q.phase]; {
		case gain > 1:
			next = next && (c.recovering || flight >= gain*pipe)
		case gain < 1:
			next = next || flight <= pipe
		}
		if next {
			q.phase, q.phaseAt = (q.phase+1)%len(bbrGains), now
		}
	}

	cwnd := c.cwnd
	if !c.recovering {
		cwnd, q.cwnd = max(cwnd, q.cwnd), 0
	}
	if q.mode == bbrCruise {
		cwnd = min(cwnd+acked, uint32(min(2*pipe, bbrWindow))+3*c.burst())
	} else if float64(cwnd) < bbrGrow*pipe+float64(3*c.burst()) {
		cwnd += acked
	}
	if now < q.empty {
		cwnd = min(cwnd, uint32(min(pipe/2, bbrWindow)))
	}
	c.cwnd = min(max(cwnd, 4*uint32(c.mss)), bbrWindow)
}

// sample takes how long s took to arrive, as the last until now, and how much arrived meanwhile. c.mu is held
func (c *tcpConn) sample(s bbrSegment, now time.Duration) {
	q := c.bbr
	q.newest, q.took = s.at, now-s.at
	old := q.rtt != 0 && now-q.rttAt > bbrShortest
	if q.rtt == 0 || q.took < q.rtt || old {
		q.rtt = q.took
	}
	if q.took <= q.rtt+q.rtt/16 {
		// as short as that
		q.rttAt = now
	}
	if old && q.mode == bbrCruise {
		q.empty = now + max(bbrEmpty, 2*c.srtt)
	}
	round := s.arrived >= q.round
	if round {
		q.round = q.arrived
		if q.rounds++; q.rounds >= bbrRounds && q.mode == bbrCruise && q.bw[0] != 0 {
			q.rounds, q.bw = 0, [2]float64{0, q.bw[0]}
		}
	}
	// what arrived since s was sent did so in that time, or was sent in a longer one
	if d := max(now-s.since, s.at-s.before); d >= q.rtt && d > 0 {
		if bw := float64(q.arrived-s.arrived) / d.Seconds(); !s.idle || bw > q.most() {
			q.bw[0] = max(q.bw[0], bw)
		}
	}
	if round && q.mode == bbrStart && !s.idle {
		if q.most() >= q.full*1.25 {
			q.full, q.flat = q.most(), 0
		} else if q.flat++; q.flat == 3 {
			q.mode = bbrDrain
		}
	}
}

// twice is called when the other side got something twice: it was late and not lost. c.mu is held
func (c *tcpConn) twice() {
	q, now := c.bbr, time.Since(tcpStarted)
	if q.late == 0 || now-q.lateAt > c.srtt {
		q.late, q.lateAt = min(q.late+max(q.rtt/4, bbrBurst), max(c.srtt, bbrBurst)), now
	}
}

// before returns what of the part before seq is lost, if the other side does not have it, and not only late.
// c.mu is held
func (c *tcpConn) before(seq uint32) uint32 {
	if c.bbr == nil {
		return seq
	}
	end := c.bbr.rack
	if int32(c.lost-end) > 0 {
		end = c.lost
	}
	if int32(seq-end) > 0 {
		return end
	}
	return seq
}

// holds reports whether the other side has what is at seq. c.mu is held
func (c *tcpConn) holds(seq uint32) bool {
	for _, b := range c.sacked {
		if int32(seq-b[0]) >= 0 && int32(seq-b[1]) < 0 {
			return true
		}
	}
	return int32(seq-c.sndUna) < 0
}

// lostAgain sends once more what was sent again and is lost as well. c.mu is held
func (c *tcpConn) lostAgain() {
	q := c.bbr
	for len(q.resent) > 0 {
		r := q.resent[0]
		if !c.holds(r.start) {
			if r.at+q.late >= q.newest || c.early() {
				return
			}
			if r.start == c.sndUna {
				c.headAt, c.stalled = time.Now(), 0
			}
			c.retransmit(r.start, r.end)
		}
		q.resent = q.resent[1:]
	}
}
