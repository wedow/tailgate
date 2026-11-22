package wireguard

// A sequence-number indexed bitmap avoids shifting 1024 bytes for every packet.
// Clearing newly exposed slots is bounded by the fixed window size. Calls are
// serialized by the peer lock; accept runs only after AEAD authentication.
type replayWindow struct {
	bits        [128]uint64
	highest     uint64
	initialized bool
}

const replayWindowSize uint64 = 8192

func (w *replayWindow) wouldAccept(counter uint64) bool {
	if !w.initialized || counter > w.highest {
		return true
	}
	if w.highest-counter >= replayWindowSize {
		return false
	}
	return w.bits[(counter%replayWindowSize)/64]&(uint64(1)<<(counter%64)) == 0
}

func (w *replayWindow) accept(counter uint64) {
	if !w.initialized {
		w.initialized = true
		w.highest = counter
	} else if counter > w.highest {
		delta := counter - w.highest
		if delta >= replayWindowSize {
			clear(w.bits[:])
		} else {
			for advance := uint64(1); advance <= delta; advance++ {
				n := w.highest + advance
				w.bits[(n%replayWindowSize)/64] &= ^(uint64(1) << (n % 64))
			}
		}
		w.highest = counter
	}
	w.bits[(counter%replayWindowSize)/64] |= uint64(1) << (counter % 64)
}
