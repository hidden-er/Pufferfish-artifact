package main

import (
	"fmt"
	"slices"
)

// Ordinals refer to a sender's order in this filtered input, starting at zero.
type loadNonceState struct {
	waiting                    map[int]map[uint64]int
	inputs                     map[int]*loadWindow
	nextInput                  int
	deferred                   int
	notified                   int
	pending, peak              int
	attemptsByID, deferredByID []int
	lastRetryByID              []int64
}

type loadNonceStats struct {
	Senders, AdjacentInversions, SendersWithInversions int
	DeferredAttempts, ReadyNotifications, PeakDeferred int
	OfferedNS, FirstEnqueuedNS, LastResubmittedNS      []int64 `json:",omitempty"`
	AttemptsByTx, DeferredByTx                         []int   `json:",omitempty"`
}

func (s *loadSim) inputReady(w *loadWindow) {
	if !s.cfg.SenderNonce || s.name != "ours" {
		s.enqueue(&s.lReady, w)
		return
	}
	// Preserve input order even if the witnesses of a later window return first.
	s.nonces.inputs[w.id] = w
	for {
		next := s.nonces.inputs[s.nonces.nextInput]
		if next == nil {
			return
		}
		delete(s.nonces.inputs, s.nonces.nextInput)
		s.nonces.nextInput++
		s.enqueue(&s.lReady, next)
	}
}

func (s *loadSim) porygonOrderedInput() bool {
	return s.name == "Porygon" && s.cfg.Causal && s.cfg.CrossPercent != nil && s.cfg.SenderNonce && !s.cfg.PorygonSplitQueues
}

func (s *loadSim) deferNonce(id int, accepted map[int]uint64, sameSlot *loadWindow) bool {
	tx := s.input.tx[id]
	issuer := tx.from
	base := s.committed.accounts[issuer].nonce
	if sameSlot != nil {
		if a, ok := sameSlot.writes[issuer]; ok {
			base = a.nonce
		}
	}
	next := base + accepted[issuer]
	if tx.nonce < next {
		panic("duplicate or stale sender nonce")
	}
	if tx.nonce == next {
		return false
	}
	s.nonces.deferred++
	if s.nonces.deferredByID != nil {
		s.nonces.deferredByID[id]++
	}
	if s.cfg.Retry == "retry" {
		if s.nonces.waiting[issuer] == nil {
			s.nonces.waiting[issuer] = map[uint64]int{}
		}
		wait := s.nonces.waiting[issuer]
		if _, ok := wait[tx.nonce]; ok {
			panic("duplicate deferred sender nonce")
		}
		wait[tx.nonce] = id
		s.nonces.pending++
		s.nonces.peak = max(s.nonces.peak, s.nonces.pending)
	}
	return true
}

// A newly finalized sender can resubmit the contiguous prefix that fits a batch.
// All members re-enter witnessing and OC conflict checks, even after notification.
func (s *loadSim) wakeNonces(w *loadWindow) {
	batch := s.cfg.Batch
	if s.cfg.NonceHeadOnly {
		batch = 1
	}
	var ready []int
	for _, id := range w.accepted {
		issuer := s.input.tx[id].from
		wait := s.nonces.waiting[issuer]
		next := s.committed.accounts[issuer].nonce
		seenCross := false
		for i := 0; i < batch; i++ {
			id, ok := wait[next]
			if !ok {
				break
			}
			if s.cfg.NonceRoutePrefix && !s.porygonOrderedInput() {
				// A local prefix followed by cross writes can share one L without
				// making an earlier nonce wait for the later finalization path.
				cross := s.input.cross(id)
				if seenCross && !cross {
					break
				}
				seenCross = seenCross || cross
			}
			ready = append(ready, id)
			delete(wait, next)
			next++
		}
		if len(wait) == 0 {
			delete(s.nonces.waiting, issuer)
		}
	}
	if len(ready) > 0 {
		slices.Sort(ready)
		s.nonces.notified += len(ready)
		s.nonces.pending -= len(ready)
		s.send("NonceReady", orderPID, publisherPID, 8+4*len(ready), func() { s.scheduleRetry(ready) })
	}
}

func (s *loadSim) checkNonce(id int, account loadAccount) {
	if s.cfg.SenderNonce && s.input.tx[id].nonce != account.nonce {
		panic(fmt.Sprintf("sender nonce mismatch at transaction %d: have %d want %d", id, account.nonce, s.input.tx[id].nonce))
	}
}

func (s *loadSim) senderOrder() loadNonceStats {
	clock := make(map[int]int64)
	inverted := make(map[int]bool)
	summary := loadNonceStats{DeferredAttempts: s.nonces.deferred, ReadyNotifications: s.nonces.notified, PeakDeferred: s.nonces.peak}
	for id, t := range s.completions {
		if t == 0 {
			continue
		}
		sender := s.input.tx[id].from
		if t < clock[sender] {
			summary.AdjacentInversions++
			inverted[sender] = true
		}
		clock[sender] = t
	}
	if s.nonces.attemptsByID != nil {
		summary.AttemptsByTx = s.nonces.attemptsByID
		summary.DeferredByTx = s.nonces.deferredByID
		summary.LastResubmittedNS = s.nonces.lastRetryByID
		summary.OfferedNS = make([]int64, s.cfg.Total)
		summary.FirstEnqueuedNS = make([]int64, s.cfg.Total)
		for id := range s.cfg.Total {
			summary.OfferedNS[id] = s.arrival(id)
			stop := min(id/s.cfg.Batch*s.cfg.Batch+s.cfg.Batch, s.cfg.Total)
			summary.FirstEnqueuedNS[id] = s.arrival(stop - 1)
		}
	}
	summary.Senders = len(clock)
	summary.SendersWithInversions = len(inverted)
	return summary
}
