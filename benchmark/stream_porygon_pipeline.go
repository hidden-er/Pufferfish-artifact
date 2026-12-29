package main

import (
	"encoding/binary"
	"slices"
	"time"
)

// The switches are independent counterfactuals for the same causal workload.
func (s *loadSim) pgFeature(feature string) bool {
	if s.name != "Porygon" || !s.cfg.Causal || s.pool == nil || s.cfg.PorygonSplitQueues || s.cfg.PorygonLegacyWire {
		return false
	}
	mode := s.cfg.PorygonPipeline
	if feature == "indices" {
		return mode == "" || mode == "indices" || mode == "indices-eager"
	}
	return mode == "indices" || mode == "indices-eager" || mode == "" || mode == "full" || mode == feature || mode == "joined" && (feature == "witness" || feature == "lists")
}

// A witnessed body does not reserve an account at the OC. Issuer order inside
// this storage batch is contiguous by construction. The OC checks the first
// nonce of each issuer and both write keys against its current proposal state.
func (s *loadSim) porygonReady(w, sameSlot *loadWindow, assigned map[int]int, next map[int]uint64) bool {
	if w.nonceGap {
		return false
	}
	for key := range w.declaredKeys {
		if _, held := s.locks[key]; held {
			return false
		}
		if other, used := assigned[key]; used && other != s.ingressLeader(w.ids[0]) {
			return false
		}
	}
	for k, first := range w.firstNonce {
		n, used := next[k]
		if !used {
			n = s.committed.accounts[k].nonce
			if sameSlot != nil {
				if a, ok := sameSlot.writes[k]; ok {
					n = a.nonce
				}
			}
		}
		if first != n {
			return false
		}
	}
	return true
}

func (s *loadSim) pgNonce(issuer int, sameSlot *loadWindow, next map[int]uint64) uint64 {
	if n, ok := next[issuer]; ok {
		return n
	}
	if sameSlot != nil {
		if a, ok := sameSlot.writes[issuer]; ok {
			return a.nonce
		}
	}
	return s.committed.accounts[issuer].nonce
}

// At a given ordering slot every owner works from the same confirmed snapshot.
func (s *loadSim) eligiblePGTx(id int, sameSlot *loadWindow, owners map[int]int, next map[int]uint64) bool {
	tx := s.input.tx[id]
	for _, k := range [2]int{tx.from, tx.to} {
		if _, locked := s.locks[k]; locked {
			return false
		}
		if owner, seen := owners[k]; seen && owner != s.input.owners[tx.from] {
			return false
		}
	}
	return s.pgNonce(tx.from, sameSlot, next) == tx.nonce
}

// Prefer a list with no retransmissions while an OC reservation is pending.
// Once the OC has no outstanding reservation, index partial blocks to
// avoid deadlock. Both policies use exactly the same per-index admission.
func (s *loadSim) allowPartialPG(hasFull bool) bool {
	return s.cfg.PorygonPipeline == "indices-eager" || !hasFull && len(s.locks) == 0
}

func (s *loadSim) partialPGReady(w, sameSlot *loadWindow, owners map[int]int, next map[int]uint64) bool {
	for _, id := range w.ids {
		if s.eligiblePGTx(id, sameSlot, owners, next) {
			return true
		}
	}
	return false
}

func (s *loadSim) readyInputIndex(room int, sameSlot *loadWindow) int {
	start := time.Now()
	defer func() { s.selectionNS += time.Since(start).Nanoseconds() }()
	for i, w := range s.lReady {
		if len(w.ids) <= room && (!s.pgFeature("witness") || s.porygonReady(w, sameSlot, nil, nil) || s.pgFeature("indices") && s.allowPartialPG(false) && s.partialPGReady(w, sameSlot, nil, nil)) {
			return i
		}
	}
	return -1
}

func (s *loadSim) takeInput(room int, sameSlot *loadWindow) *loadWindow {
	if !s.pgFeature("witness") && !s.pgFeature("lists") {
		return popLoad(&s.lReady)
	}
	i := s.readyInputIndex(room, sameSlot)
	if i < 0 {
		return nil
	}
	w := s.lReady[i]
	s.lReady = slices.Delete(s.lReady, i, i+1)
	return w
}

// The OC pays for a current state read before sending agreed work to ESCs.
// Same-slot predecessor roots have already been installed at this point.
func (s *loadSim) pgReadForExecution(w *loadWindow, run func()) {
	keys := map[int]bool{}
	for _, id := range w.accepted {
		if s.input.cross(id) {
			tx := s.input.tx[id]
			keys[tx.from], keys[tx.to] = true, true
		}
	}
	if len(keys) == 0 || !s.cfg.OCState {
		run()
		return
	}
	n := len(keys)
	s.send("OCRead", orderPID, storagePID, 4*n, func() {
		s.work(storagePID, "read_declared", s.cost("open_snapshot", float64(n)/(2*calibrationSpan)), func() {
			s.send("DeclaredStates", storagePID, orderPID, 48*n, func() {
				s.work(orderPID, "check_conflicts", s.cost("derive_plan", float64(len(w.accepted))/calibrationBatch), run)
			})
		})
	})
}

// Pin one immutable bundle at the confirmed L or U snapshot. The first request
// pays the storage encoding cost. Every recipient pays transfer and verification.
type pgOpening struct {
	verifiedBase   map[int]loadAccount
	keys           []int
	data           []byte
	root           digest
	leaves         int
	buildNS        int64
	started, ready bool
	waiters        []func()
}

func pinPGOpening(state *loadLedger, keys map[int]bool) *pgOpening {
	start := time.Now()
	sorted, data := snapshotBundle(state, keys)
	return &pgOpening{keys: sorted, data: data, root: state.nodes[1], leaves: state.leaves, buildNS: time.Since(start).Nanoseconds()}
}

func (s *loadSim) deliverPGOpening(b *pgOpening, requester, member int, request, reply string, done func(map[int]loadAccount)) {
	send := func() {
		s.send(reply, storagePID, member, len(b.data)+32, func() {
			start := time.Now()
			vals, _, err := readSnapshotBundle(b.keys, b.data, b.leaves, b.root)
			if err != nil {
				panic(err)
			}
			s.work(member, "verify_"+reply, s.measured(start), func() {
				if b.verifiedBase == nil {
					b.verifiedBase = vals
				}
				done(vals)
			})
		})
	}
	s.send(request, requester, storagePID, 32+4*len(b.keys), func() {
		if b.ready {
			send()
			return
		}
		b.waiters = append(b.waiters, send)
		if b.started {
			return
		}
		b.started = true
		s.work(storagePID, "encode_"+reply, b.buildNS, func() {
			b.ready = true
			for _, f := range b.waiters {
				f()
			}
			b.waiters = nil
		})
	})
}

func (s *loadSim) pinPGInputs(w *loadWindow) {
	var sets [committees]map[int]bool
	for _, id := range w.accepted {
		tx := s.input.tx[id]
		g := s.input.owners[tx.from]
		if sets[g] == nil {
			sets[g] = map[int]bool{}
		}
		sets[g][tx.from], sets[g][tx.to] = true, true
	}
	for g, keys := range sets {
		if len(keys) > 0 {
			w.pgProofs[g] = pinPGOpening(s.committed, keys)
		}
	}
}

// The OC combines eligible ESC blocks in one ordered list. Two blocks at the
// same ESC can share keys in this round. Outsiders and uncommitted prior
// rounds still exclude the key. Each block keeps its witnessed hash and order.
func (s *loadSim) collectPorygonList(sameSlot *loadWindow) *loadWindow {
	start := time.Now()
	defer func() { s.selectionNS += time.Since(start).Nanoseconds() }()
	var parts []*loadWindow
	owners := map[int]int{}
	next := map[int]uint64{}
	room := s.cfg.Batch
	for room > 0 {
		before := len(parts)
		for i, w := range s.lReady {
			if w == nil || len(w.ids) > room {
				continue
			}
			g := s.ingressLeader(w.ids[0])
			if !s.porygonReady(w, sameSlot, owners, next) {
				continue
			}
			parts = append(parts, w)
			room -= len(w.ids)
			s.lReady[i] = nil
			for k := range w.declaredKeys {
				owners[k] = g
			}
			for _, id := range w.ids {
				tx := s.input.tx[id]
				next[tx.from] = tx.nonce + 1
			}
		}
		if len(parts) == before {
			break
		}
	}
	// Prefer blocks that can be included in full, then fill remaining space
	// with partially eligible blocks. Capacity counts the complete source body.
	// Sender-nonce dependencies and write conflicts have separate checks.
	if s.pgFeature("indices") && s.allowPartialPG(len(parts) > 0) {
		for i, w := range s.lReady {
			if w == nil || len(w.ids) > room || !s.partialPGReady(w, sameSlot, owners, next) {
				continue
			}
			parts = append(parts, w)
			s.lReady[i] = nil
			room -= len(w.ids)
			for _, id := range w.ids {
				if !s.eligiblePGTx(id, sameSlot, owners, next) {
					continue
				}
				tx := s.input.tx[id]
				g := s.input.owners[tx.from]
				owners[tx.from], owners[tx.to] = g, g
				next[tx.from] = tx.nonce + 1
			}
		}
	}
	if len(parts) == 0 {
		return nil
	}
	s.lReady = slices.DeleteFunc(s.lReady, func(w *loadWindow) bool { return w == nil })
	combined := &loadWindow{id: s.nextID}
	s.nextID++
	var body []byte
	for _, w := range parts {
		combined.ids = append(combined.ids, w.ids...)
		if s.pgFeature("indices") {
			g := s.ingressLeader(w.ids[0])
			combined.groups[g] = append(combined.groups[g], w.ids...)
		}
		combined.witnessCount += w.witnessCount
		body = append(body, w.auth[:]...)
		body = binary.BigEndian.AppendUint32(body, uint32(len(w.ids)))
	}
	// The enclosing selection timer includes this commitment exactly once.
	combined.auth = keccak256(body)
	for i := range combined.inputMaterial {
		ready := threshold(len(parts), combined.inputMaterial[i].set)
		for _, w := range parts {
			w.inputMaterial[i].wait(ready)
		}
	}
	return combined
}
