package main

import (
	"crypto/ed25519"
	"encoding/binary"
	"slices"
	"time"
)

// Storage builds witnessed blocks from bodies it has received. It may hold a
// conflicting body until a released version is available, without changing the
// independent conflict and nonce checks performed by the OC.
type porygonPool struct {
	creditByTx                        []*int
	readyAt, orderWait, lastAccountQC []int64
	trace                             []pgInputTrace
	held                              map[int]int
	uses                              map[int]int
	arrivedAt                         []int64
	reasons                           []byte
	stats                             porygonPoolStats
	next                              []uint64
	scanning                          bool
	tickPending                       bool
}

// Wait counters count distinct transactions for each observed reason. A transaction
// can see several reasons over successive scans. Time starts at storage receipt.
type pgInputTrace struct {
	ID, Slot, Tx, Blocks, WitnessBeforePriorQC int
	Rejected                                   int `json:",omitempty"`
	LatestWitness, QC                          int64
}
type porygonPoolStats struct {
	Ordered                                                    []pgInputTrace `json:",omitempty"`
	NonceWait, OutstandingKeyWait, DifferentESCWait, RouteWait int
	IndexedNonceGaps                                           int `json:",omitempty"`
	Scans, WitnessedBlocks                                     int
	OrderWaitP95MS, StorageWaitP50MS, StorageWaitP95MS         float64
}

func (p *porygonPool) markWait(id int, flag byte, counter *int) {
	if p.reasons[id]&flag == 0 {
		p.reasons[id] |= flag
		*counter++
	}
}

func (s *loadSim) fillPorygonBlock() []int {
	if s.pgFeature("joined") && !s.cfg.PorygonPackByESC {
		n := min(s.cfg.Batch, len(s.waiting))
		ids := slices.Clone(s.waiting[:n])
		s.waiting = s.waiting[n:]
		s.pool.stats.Scans++
		if n > 0 {
			s.pool.stats.WitnessedBlocks++
		}
		return ids
	}
	early := s.pgFeature("witness")
	s.pool.stats.Scans++
	var queues [committees][]int
	var order []int
	for _, id := range s.waiting {
		g := s.input.owners[s.input.tx[id].from]
		if len(queues[g]) == 0 {
			order = append(order, g)
		}
		queues[g] = append(queues[g], id)
	}
	selected := make(map[int]bool)
	assigned := make(map[int]int)
	counts := make(map[int]uint64)
	crossed := make(map[int]bool)
	var ids []int
	for _, g := range order {
		for _, id := range queues[g] {
			if len(ids) == s.cfg.Batch {
				break
			}
			tx := s.input.tx[id]
			if tx.nonce != s.pool.next[tx.from]+counts[tx.from] {
				s.pool.markWait(id, 1, &s.pool.stats.NonceWait)
				continue
			}
			if _, ok := s.pool.held[tx.from]; ok && !early {
				s.pool.markWait(id, 2, &s.pool.stats.OutstandingKeyWait)
				continue
			}
			if _, ok := s.pool.held[tx.to]; ok && !early {
				s.pool.markWait(id, 2, &s.pool.stats.OutstandingKeyWait)
				continue
			}
			if other, ok := assigned[tx.from]; ok && other != g {
				s.pool.markWait(id, 4, &s.pool.stats.DifferentESCWait)
				continue
			}
			if other, ok := assigned[tx.to]; ok && other != g {
				s.pool.markWait(id, 4, &s.pool.stats.DifferentESCWait)
				continue
			}
			remote := s.input.cross(id)
			if s.cfg.PorygonSplitQueues && crossed[tx.from] && !remote {
				s.pool.markWait(id, 8, &s.pool.stats.RouteWait)
				continue
			}
			crossed[tx.from] = crossed[tx.from] || remote
			assigned[tx.from], assigned[tx.to] = g, g
			counts[tx.from]++
			if !early {
				s.pool.uses[tx.from]++
				s.pool.uses[tx.to]++
			}
			ids = append(ids, id)
			selected[id] = true
		}
	}
	if len(ids) > 0 {
		s.pool.stats.WitnessedBlocks++
		s.waiting = slices.DeleteFunc(s.waiting, func(id int) bool { return selected[id] })
		if early {
			for k, n := range counts {
				s.pool.next[k] += n
			}
		} else {
			for k := range assigned {
				s.pool.held[k] = s.nextID
			}
		}
		slices.Sort(ids)
	}
	return ids
}

func (s *loadSim) pumpPorygonPool() {
	if s.pool.scanning || s.active >= s.cfg.Inflight || len(s.waiting) == 0 {
		return
	}
	// An optional comparison packs once at the next configured round boundary.
	// With no paced slots there is no waiting interval.
	if period := s.cfg.SlotPeriodNS; s.cfg.PorygonRoundPacking && period > 0 && s.net.now%period != 0 {
		if !s.pool.tickPending {
			s.pool.tickPending = true
			s.net.at((s.net.now/period+1)*period, func() {
				s.pool.tickPending = false
				s.pump()
			})
		}
		return
	}
	start := time.Now()
	ids := s.fillPorygonBlock()
	s.pool.scanning = true
	s.work(storagePID, "pack_witnessed_input", time.Since(start).Nanoseconds(), func() {
		s.pool.scanning = false
		if len(ids) > 0 {
			s.dispatchLoad(ids)
			s.pump()
		}
		// An arrival/release can land while a scan is being charged to the CPU.
		if len(ids) == 0 && s.poolDirty {
			s.pump()
		}
	})
	s.poolDirty = false
}

func (s *loadSim) notifyPorygonPool(w *loadWindow) {
	start := time.Now()
	msg := binary.BigEndian.AppendUint64(nil, uint64(w.id))
	msg = append(msg, w.root[:]...)
	for _, id := range w.accepted {
		msg = binary.BigEndian.AppendUint32(msg, uint32(id))
	}
	hash := keccak256(msg)
	sig := ed25519.Sign(s.keys[publisherPID], hash[:])
	s.work(publisherPID, "sign_pool_release", s.measured(start), func() {
		s.send("CertifiedPoolRelease", publisherPID, storagePID, len(msg)+len(sig), func() {
			start := time.Now()
			check := keccak256(msg)
			if !ed25519.Verify(s.keys[publisherPID].Public().(ed25519.PublicKey), check[:], sig) {
				panic("invalid certified account release")
			}
			s.work(storagePID, "verify_pool_release", s.measured(start), func() {
				batch := int(binary.BigEndian.Uint64(msg))
				for at := 8 + len(w.root); at < len(msg); at += 4 {
					id := int(binary.BigEndian.Uint32(msg[at:]))
					tx := s.input.tx[id]
					if s.pool.next[tx.from] != tx.nonce {
						panic("noncontiguous published account release")
					}
					s.pool.next[tx.from]++
					for _, k := range [2]int{tx.from, tx.to} {
						if owner, ok := s.pool.held[k]; !ok || owner != batch || s.pool.uses[k] <= 0 {
							panic("unexpected storage reservation")
						}
						s.pool.uses[k]--
						if s.pool.uses[k] == 0 {
							delete(s.pool.held, k)
							delete(s.pool.uses, k)
						}
					}
				}
				s.pump()
			})
		})
	})
}
