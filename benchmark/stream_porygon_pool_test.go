package main

import (
	"slices"
	"testing"
)

func TestPorygonOrderedLocalCheckpoint(t *testing.T) {
	percent := 90
	s := loadSim{name: "Porygon", cfg: loadConfig{Causal: true, SenderNonce: true, CrossPercent: &percent},
		input: &loadInput{owners: []int{0, 0, 0, 1, 0, 0},
			tx: []loadTx{{from: 0, to: 1}, {from: 0, to: 3, nonce: 1}, {from: 0, to: 1, nonce: 2}, {from: 1, to: 2}, {from: 4, to: 5}}}}
	local, cross := &loadWindow{retain: map[int]bool{}}, &loadWindow{}
	s.splitPorygonResults([]int{0, 1, 2, 3, 4}, local, cross)
	if !slices.Equal(local.accepted, []int{0, 4}) || !slices.Equal(cross.accepted, []int{1, 2, 3}) ||
		len(cross.heldLocal) != 2 || !cross.heldLocal[2] || !cross.heldLocal[3] {
		t.Fatalf("checkpoint dependency lost: local %v, delayed %v", local.accepted, cross.accepted)
	}
}

func TestPorygonPoolReservesBothKeys(t *testing.T) {
	// From ESC 0, one payer submits cross, local and cross writes. ESC 1
	// wants the same recipient. A different ESC 1 payer can still proceed.
	s := loadSim{cfg: loadConfig{Batch: 4}, input: &loadInput{owners: []int{0, 1, 0, 1, 1},
		tx: []loadTx{{from: 0, to: 1}, {from: 0, to: 2, nonce: 1}, {from: 0, to: 1, nonce: 2},
			{from: 1, to: 2}, {from: 3, to: 4}, {from: 0, to: 2, nonce: 3}}}}
	s.pool = &porygonPool{held: map[int]int{}, uses: map[int]int{}, next: make([]uint64, 5), reasons: make([]byte, 6)}
	s.waiting = []int{0, 1, 2, 3, 4, 5}
	if ids := s.fillPorygonBlock(); !slices.Equal(ids, []int{0, 1, 2, 5}) {
		t.Fatalf("same-ESC nonce prefix lost: %v", ids)
	}
	s.nextID++
	if ids := s.fillPorygonBlock(); !slices.Equal(ids, []int{4}) || !slices.Equal(s.waiting, []int{3}) {
		t.Fatalf("reservation leaked or stalled an independent payer: %v, pending %v", ids, s.waiting)
	}
	if s.pool.uses[0] != 4 || s.pool.uses[1] != 2 || s.pool.stats.OutstandingKeyWait != 1 {
		t.Fatalf("wrong outstanding versions: %v, %+v", s.pool.uses, s.pool.stats)
	}
}

func TestPorygonJointListEnforcesRoundConflicts(t *testing.T) {
	s := loadSim{name: "Porygon", cfg: loadConfig{Causal: true, Batch: 5}, pool: &porygonPool{}, costs: &placementCosts{},
		committed: &loadLedger{accounts: make([]loadAccount, 5)}, locks: map[int]int{4: 9},
		input: &loadInput{owners: []int{0, 0, 1, 0, 0}, tx: []loadTx{
			{from: 0, to: 1}, {from: 0, to: 1, nonce: 1}, {from: 2, to: 1}, {from: 3, to: 4}, {from: 0, to: 1, nonce: 3},
		}}}
	for _, id := range []int{1, 0, 2, 3, 4} {
		tx := s.input.tx[id]
		w := &loadWindow{ids: []int{id}, firstNonce: map[int]uint64{tx.from: tx.nonce},
			declaredKeys: map[int]bool{tx.from: true, tx.to: true}, witnessCount: 1}
		for i := range w.inputMaterial {
			w.inputMaterial[i].set()
		}
		s.lReady = append(s.lReady, w)
	}
	got := s.collectPorygonList(nil)
	if !slices.Equal(got.ids, []int{0, 1}) || got.witnessCount != 2 || len(s.lReady) != 3 {
		t.Fatalf("admitted %v; remaining %d", got.ids, len(s.lReady))
	}
	for i := range got.inputMaterial {
		if !got.inputMaterial[i].ready {
			t.Fatalf("missing declaration at member %d", i)
		}
	}
}

func TestPorygonInputCanDependOnRootInItsOwnProposal(t *testing.T) {
	s := loadSim{committed: &loadLedger{accounts: make([]loadAccount, 2)}, locks: map[int]int{}}
	w := &loadWindow{firstNonce: map[int]uint64{0: 1}, declaredKeys: map[int]bool{0: true, 1: true}}
	root := &loadWindow{writes: map[int]loadAccount{0: {nonce: 1}}}
	if s.porygonReady(w, nil, nil, nil) || !s.porygonReady(w, root, nil, nil) {
		t.Fatal("incorrect admission at joint T/L boundary")
	}
	s.locks[1] = 2
	if s.porygonReady(w, root, nil, nil) {
		t.Fatal("uncommitted recipient write escaped conflict check")
	}
}

func TestPorygonIndexedAdmissionKeepsFullWitnessedBody(t *testing.T) {
	s := loadSim{name: "Porygon", cfg: loadConfig{Causal: true, SenderNonce: true, Batch: 4, PorygonPipeline: "indices-eager"},
		pool: &porygonPool{}, costs: &placementCosts{}, committed: &loadLedger{accounts: make([]loadAccount, 5)}, locks: map[int]int{4: 9},
		input: &loadInput{owners: []int{0, 0, 0, 0, 0}, tx: []loadTx{
			{from: 0, to: 4}, {from: 1, to: 2}, {from: 0, to: 3, nonce: 1},
		}}}
	w := &loadWindow{ids: []int{0, 1, 2}, firstNonce: map[int]uint64{0: 0, 1: 0}, declaredKeys: map[int]bool{0: true, 1: true, 2: true, 3: true, 4: true}, witnessCount: 1}
	s.lReady = []*loadWindow{w}
	group := s.collectPorygonList(nil)
	if group == nil || !slices.Equal(group.ids, w.ids) || !slices.Equal(group.groups[0], w.ids) {
		t.Fatal("missing original certified IDs in partial admission")
	}
	reject := s.admit(group, nil)
	if !slices.Equal(group.accepted, []int{1}) || !slices.Equal(reject, []int{0, 2}) || s.crossReject != 1 || s.pool.stats.IndexedNonceGaps != 1 {
		t.Fatalf("wrong accepted and rejected indices: %v, %v", group.accepted, reject)
	}
	s.cfg.PorygonPipeline = "indices"
	if s.allowPartialPG(false) {
		t.Fatal("speculative inclusion with a pending reservation")
	}
	clear(s.locks)
	if s.allowPartialPG(true) || !s.allowPartialPG(false) {
		t.Fatal("partial schedule cannot make progress when idle")
	}
}
