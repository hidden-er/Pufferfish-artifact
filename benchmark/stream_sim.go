package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"math"
	"slices"
	"time"
)

type loadResources struct {
	peakProposalBytes                  int
	cpuFree, cpuNS, linkNS             map[int]int64
	rxNS                               map[int]int64
	bytes, messages, wireWait, cpuWait int64
	byKind                             map[string][2]int64
}
type loadConfig struct {
	PorygonPackByESC                bool   `json:",omitempty"`
	PorygonBlockLimit               int    `json:",omitempty"`
	PorygonPipeline                 string `json:",omitempty"`
	PorygonLegacyWire               bool   `json:",omitempty"`
	PorygonRoundPacking             bool   `json:",omitempty"`
	PorygonEagerBatches             bool   `json:",omitempty"`
	PorygonSplitQueues              bool   `json:",omitempty"`
	FoliumTrainedRanges             bool   `json:",omitempty"`
	FoliumContract                  bool   `json:",omitempty"`
	PauseFollowerNS                 int64  `json:",omitempty"`
	PauseFollowerGroup, PauseWindow int    `json:",omitempty"`
	PauseHandoffNS                  int64  `json:",omitempty"`
	VoterArchives                   bool   `json:",omitempty"`
	PrepareAfterCommit              bool   `json:",omitempty"`
	PrecomputedPlan                 bool   `json:",omitempty"`
	LedgerHashOrder                 bool   `json:",omitempty"`
	NativeChain                     bool   `json:",omitempty"`
	AccountPairs                    int    `json:",omitempty"`
	SharedRanges                    bool   `json:",omitempty"`
	WorkerHosts                     int    `json:",omitempty"`
	Causal                          bool   `json:",omitempty"`
	TaskCapacity                    int    `json:",omitempty"`

	ReplicaConfirmations               bool   `json:",omitempty"`
	FoliumCommitArchive                bool   `json:",omitempty"`
	FoliumAtProposal                   bool   `json:",omitempty"`
	SlotPeriodNS                       int64  `json:",omitempty"`
	FoliumFollowers                    int    `json:",omitempty"`
	FoliumProof                        string `json:",omitempty"`
	NonceRoutePrefix                   bool   `json:",omitempty"`
	CrossPercent                       *int   `json:",omitempty"`
	HistorySpan                        int    `json:",omitempty"`
	NonceHeadOnly                      bool   `json:",omitempty"`
	SenderNonce                        bool   `json:",omitempty"`
	AuditNonce                         bool   `json:",omitempty"`
	Batch, Total, Inflight, Rate       int
	LinkBPS, StorageBPS, PropagationNS int64
	Pattern, Cost, Retry, Grouping     string
	OCState, Record, ResourceDetail    bool
	Offset                             int
	SealNS, RetryDelayNS, RetryCapNS   int64
	SameSlotRelease                    bool
	CPUFactor                          float64
}
type loadWindow struct {
	pgProofs                                      [committees]*pgOpening
	rejected                                      []int
	nonceGap                                      bool
	firstNonce                                    map[int]uint64
	declaredKeys                                  map[int]bool
	claimedAt                                     int64
	orderSentAt                                   int64
	orderMemberReady                              [committees][members]loadSignal
	replyReady, replyReleased                     int64
	localArchiveEnd                               int64
	preparedTasks                                 []loadTask
	planReady                                     loadSignal
	plannerInput, approvalReady                   [orderReplicas]loadSignal
	derivedPlan                                   [orderReplicas]digest
	voterPlan                                     [orderReplicas]loadSignal
	originalAt, inputsReady                       [committees][members]loadSignal
	prepAt, planAt, firstExecution, completedPrep int64
	planHash                                      digest

	inputMaterial  [orderReplicas + 1]loadSignal
	taskCounts     [committees]int
	schedule       planStats
	delegatedRoots int

	storageRoot                           digest
	voterRecords                          [orderReplicas][]byte
	verifiedRoots                         [orderReplicas]digest
	verifier                              [orderReplicas]loadSignal
	boundaryProofBytes, recordBytes       int
	proposed, allAnswers, matched, sealed int64

	updateEvidence                           int
	heldLocal                                map[int]bool
	pairedUpdate                             *loadWindow
	rootReceived, updateQueued               bool
	inputSlot, updateSlot, finalSlot         int
	witnessCount                             int
	partsLeft                                *int
	retain                                   map[int]bool
	inputQC, exeReady, updateQC, ownersReady int64
	route                                    string
	id                                       int
	ids                                      []int
	groups                                   [committees][]int
	accepted                                 []int
	auth                                     digest
	writes                                   map[int]loadAccount
	material, evidence                       int
	groupingNS                               int64
	parent, root                             digest
	qc, durable                              bool
	broadcastAt, leaderQCAt, durableAt       int64
}
type loadSim struct {
	selectionNS               int64
	pool                      *porygonPool
	poolDirty                 bool
	broadcastTime, leaderFree int64
	nativeFolium              *foliumTrace

	lastSlotStart                                   int64
	nextReadyRoot                                   int
	followerDispatches, ownerRoutedTx, localRootTx  int
	heldLocalTx                                     int
	nonces                                          loadNonceState
	cfg                                             loadConfig
	name                                            string
	input                                           *loadInput
	net                                             simNetwork
	keys                                            *simKeys
	service                                         map[string]map[string]float64
	costs                                           *placementCosts
	planner                                         adaptivePlanner
	planning                                        [1 + orderReplicas]planningWorkspace
	followers                                       []loadAccount
	geometry                                        []uint64
	staged, committed                               *loadLedger
	locks                                           map[int]int
	waiting                                         []int
	lReady, uReady, tReady                          []*loadWindow
	foliumQueued                                    []*loadWindow
	executing                                       *loadWindow
	ordered                                         []*loadWindow
	rootJobs                                        []*loadWindow
	nextRoot, nextFolium                            int
	foliumReady                                     map[int]*loadWindow
	active, peakActive, peakWaiting, nextID         int
	busy                                            bool
	pendingSeal                                     bool
	attempts, crossReject, sameReject, slots, joint int
	completions                                     []int64
	firstDispatch                                   []int64
	retryCount                                      []int
	windows                                         []loadMark
	regrouped, depthSum, edgeSum                    int
	peakLocks                                       int
	latestPublication                               int64
}
type loadMark struct {
	At    int64
	Count int
	Batch int
	Kind  string
}
type loadModel map[string]map[string]map[string]float64

func (s *loadSim) cost(stage string, scale float64) int64 {
	m, ok := s.service[stage]
	if !ok {
		panic("missing native service: " + s.name + "/" + stage)
	}
	return int64(math.Round(m[s.cfg.Cost] * scale))
}
func (s *loadSim) host(pid int) int {
	if s.cfg.WorkerHosts == 0 || pid >= storagePID {
		return pid
	}
	if s.name == "Folium" {
		return (pid / members) % s.cfg.WorkerHosts
	}
	// Rotate both leaders and followers. A flat PID modulo hosts places
	// every leader on the same host when the host count equals members.
	if committees == 10 && members == 4 {
		return pid % s.cfg.WorkerHosts // archived experiment
	}
	return (pid/members + pid%members) % s.cfg.WorkerHosts
}
func (s *loadSim) work(pid int, stage string, ns int64, done func()) {
	s.net.work(s.host(pid), stage, time.Duration(float64(max(ns, 0))*s.cfg.CPUFactor), 0, done)
}
func (s *loadSim) send(kind string, from, to, bytes int, f func()) {
	s.net.send(kind, s.host(from), s.host(to), 0, bytes, f)
}

type loadSignal struct {
	ready   bool
	waiting func()
}

func (s *loadSignal) wait(f func()) {
	if s.ready {
		f()
	} else {
		if s.waiting != nil {
			panic("duplicate verifier waiter")
		}
		s.waiting = f
	}
}
func (s *loadSignal) set() {
	if s.ready {
		panic("duplicate verifier signal")
	}
	s.ready = true
	if s.waiting != nil {
		s.waiting()
		s.waiting = nil
	}
}

func (s *loadSim) ingressLeader(id int) int {
	if s.cfg.Causal && s.name == "ours" {
		return id % committees
	}
	return s.input.owners[s.input.tx[id].from]
}
func threshold(required int, done func()) func() {
	n := 0
	return func() {
		n++
		if n == required {
			done()
		}
	}
}
func (s *loadSim) arrival(id int) int64                    { return (int64(2*id+1) * 1e9) / (2 * int64(s.cfg.Rate)) }
func (s *loadSim) enqueue(q *[]*loadWindow, w *loadWindow) { *q = append(*q, w); s.trySlot() }
func popLoad(q *[]*loadWindow) *loadWindow {
	if len(*q) == 0 {
		return nil
	}
	w := (*q)[0]
	(*q)[0] = nil
	*q = (*q)[1:]
	return w
}
func (s *loadSim) pump() {
	s.peakWaiting = max(s.peakWaiting, len(s.waiting))
	if s.pool != nil {
		if s.pool.scanning {
			s.poolDirty = true
			return
		}
		s.pumpPorygonPool()
		return
	}
	for s.active < s.cfg.Inflight && len(s.waiting) > 0 {
		n := min(len(s.waiting), s.cfg.Batch)
		ids := slices.Clone(s.waiting[:n])
		s.waiting = s.waiting[n:]
		if s.porygonOrderedInput() {
			slices.Sort(ids)
		}
		s.dispatchLoad(ids)
	}
}
func (s *loadSim) dispatchLoad(ids []int) {
	s.active++
	s.peakActive = max(s.peakActive, s.active)
	if s.pgFeature("joined") {
		left := len(ids)
		for _, id := range ids {
			s.pool.creditByTx[id] = &left
		}
		s.witnessPGGroups(ids)
	} else {
		s.witnessInput(ids)
	}
}

// Retried indices keep their original client envelope until publication.
func (s *loadSim) witnessPGGroups(ids []int) {
	var groups [committees][]int
	for _, id := range ids {
		g := s.ingressLeader(id)
		groups[g] = append(groups[g], id)
	}
	limit := s.cfg.PorygonBlockLimit
	if limit == 0 {
		limit = 2000
	}
	for _, group := range groups {
		// The original prototype uses 2,000 transactions per storage block.
		for len(group) > 0 {
			n := min(len(group), limit)
			s.witnessInput(group[:n])
			group = group[n:]
		}
	}
}

func (s *loadSim) witnessInput(ids []int) {
	w := &loadWindow{id: s.nextID, ids: ids}
	if s.pgFeature("witness") {
		last := map[int]uint64{}
		w.firstNonce = map[int]uint64{}
		w.declaredKeys = map[int]bool{}
		for _, id := range ids {
			tx := s.input.tx[id]
			if _, ok := w.firstNonce[tx.from]; !ok {
				w.firstNonce[tx.from] = tx.nonce
			} else if last[tx.from]+1 != tx.nonce {
				w.nonceGap = true
			}
			last[tx.from] = tx.nonce
			w.declaredKeys[tx.from], w.declaredKeys[tx.to] = true, true
		}
	}
	s.nextID++
	s.attempts += len(ids)
	var bytes []byte
	if s.cfg.Causal {
		bytes = append(bytes, s.input.scope[:]...)
	}
	for _, id := range w.ids {
		if s.nonces.attemptsByID != nil {
			s.nonces.attemptsByID[id]++
		}
		if s.firstDispatch[id] < 0 && !(s.name == "Folium" && s.cfg.FoliumAtProposal) {
			s.firstDispatch[id] = s.net.now
		}
		g := s.ingressLeader(id)
		w.groups[g] = append(w.groups[g], id)
		bytes = binary.BigEndian.AppendUint32(bytes, uint32(id))
	}
	w.auth = keccak256(bytes)
	if s.cfg.Causal && s.name == "Folium" {
		s.send("SubmitBatch", publisherPID+1, orderPID, loadBytes(s.input, w.ids), func() { s.enqueue(&s.foliumQueued, w) })
	} else if s.name == "Folium" && s.cfg.FoliumAtProposal {
		s.enqueue(&s.foliumQueued, w)
	} else if s.name == "Folium" {
		s.folium(w)
	} else {
		s.witness(w)
	}
}
func (s *loadSim) witness(w *loadWindow) {
	blocks := s.witnessBlocks(w)
	w.witnessCount = len(blocks)
	afterWitness := func() {
		push := func() {
			if s.pool != nil {
				for _, id := range w.ids {
					s.pool.readyAt[id] = s.net.now
				}
			}
			s.inputReady(w)
		}
		if s.name == "Porygon" && s.cfg.OCState && !s.pgFeature("witness") {
			// Read declared states once for distinct accounts; keys arrive with the witnessed input.
			seen := map[int]bool{}
			for _, id := range w.ids {
				if s.cfg.CrossPercent != nil && !s.input.cross(id) {
					continue
				}
				t := s.input.tx[id]
				seen[t.from] = true
				seen[t.to] = true
			}
			if len(seen) == 0 {
				push()
				return
			}
			s.send("OCRead", orderPID, storagePID, 4*len(seen), func() {
				s.work(storagePID, "read_declared", s.cost("open_snapshot", float64(len(seen))/(2*calibrationSpan)), func() {
					s.send("DeclaredStates", storagePID, orderPID, 48*len(seen), func() {
						s.work(orderPID, "check_conflicts", s.cost("derive_plan", float64(len(w.ids))/calibrationBatch), push)
					})
				})
			})
		} else {
			push()
		}
	}
	ready := threshold(len(blocks), func() {
		if s.cfg.Causal {
			w.inputMaterial[0].wait(afterWitness)
		} else {
			afterWitness()
		}
	})
	var received [orderReplicas + 1]func()
	if s.cfg.Causal {
		for i := range received {
			received[i] = threshold(len(blocks), func() {
				w.inputMaterial[i].set()
				if i < orderReplicas && s.name == "ours" {
					w.plannerInput[i].set()
				}
			})
		}
	}
	if s.cfg.Causal && s.name == "ours" && !s.cfg.PrepareAfterCommit {
		w.inputMaterial[orderReplicas].wait(func() { s.prepareTaskInputs(w) })
	}
	for _, ids := range blocks {
		g := s.ingressLeader(ids[0])
		payload := loadBytes(s.input, ids)
		count := threshold(quorum, ready)
		source := storagePID
		if s.cfg.Causal && s.name == "ours" {
			source = g * members
		}
		fanout := func() {
			if s.cfg.Causal {
				start := time.Now()
				var data []byte
				for _, id := range ids {
					tx := s.input.tx[id]
					data = binary.BigEndian.AppendUint32(data, uint32(id))
					data = append(data, s.input.wire.txID(id)...)
					data = append(data, foliumAddress(s.input.addresses[tx.from])...)
					data = append(data, foliumAddress(s.input.addresses[tx.to])...)
				}
				commitment := keccak256(data)
				signature := ed25519.Sign(s.keys[source], commitment[:])
				s.work(source, "prepare_declarations", s.measured(start), func() {
					for i := range received {
						pid := orderPID + i
						if i == orderReplicas {
							pid = storagePID
						}
						s.send("SignedBatchDeclarations", source, pid, len(data)+32+len(signature), func() {
							start := time.Now()
							if len(data) != 76*len(ids) || keccak256(data) != commitment || !ed25519.Verify(s.keys[source].Public().(ed25519.PublicKey), commitment[:], signature) {
								panic("incomplete transaction declarations")
							}
							s.work(pid, "check_batch_declarations", s.measured(start), received[i])
						})
					}
				})
			}
			for m := range members {
				pid := g*members + m
				s.send("AvailabilityBatch", source, pid, payload, func() {
					if s.cfg.Causal && s.name == "ours" {
						w.originalAt[g][m].set()
					}
					s.work(pid, "witness", s.cost("witness", 1), func() {
						s.send("Witness", pid, orderPID, 97, func() { s.work(orderPID, "verify_witness", s.cost("verify_witness", 1), count) })
					})
				})
			}
		}
		if s.cfg.Causal && s.pool == nil {
			s.send("SubmitBatch", publisherPID+1, source, payload, fanout)
		} else {
			fanout()
		}
	}
}
func (s *loadSim) admit(w, sameSlot *loadWindow) []int {
	var reject []int
	local := map[int]int{}
	var acceptedBySender map[int]uint64
	if s.cfg.SenderNonce {
		acceptedBySender = map[int]uint64{}
	}
	ids := w.ids
	if s.cfg.CrossPercent != nil && !s.porygonOrderedInput() {
		ids = make([]int, 0, len(w.ids))
		for _, id := range w.ids {
			if !s.input.cross(id) {
				ids = append(ids, id)
			}
		}
		for _, id := range w.ids {
			if s.input.cross(id) {
				ids = append(ids, id)
			}
		}
	}
	for _, id := range ids {
		tx := s.input.tx[id]
		g := s.input.owners[tx.from]
		if s.pgFeature("indices") {
			base := s.pgNonce(tx.from, sameSlot, nil)
			if tx.nonce != base+acceptedBySender[tx.from] {
				s.pool.stats.IndexedNonceGaps++
				reject = append(reject, id)
				continue
			}
		} else if s.cfg.SenderNonce && s.deferNonce(id, acceptedBySender, sameSlot) {
			continue
		}
		a, aok := local[tx.from]
		b, bok := local[tx.to]
		if _, f := s.locks[tx.from]; f {
			s.crossReject++
		} else if _, f := s.locks[tx.to]; f {
			s.crossReject++
		} else if aok && a != g || bok && b != g {
			s.sameReject++
		} else {
			local[tx.from] = g
			local[tx.to] = g
			if s.cfg.SenderNonce {
				acceptedBySender[tx.from]++
			}
			w.accepted = append(w.accepted, id)
			continue
		}
		reject = append(reject, id)
	}
	for k := range local {
		s.locks[k] = w.id
	}
	s.peakLocks = max(s.peakLocks, len(s.locks))
	return reject
}

// One leader and three backups. Per-node CPU lanes and per-source egress queues
// span all overlapping roles, proposals and windows, including redundant votes.
func (s *loadSim) pbft(tag digest, payload int, verify, backupExtra int64, replicaCommitted func(int), broadcast, done func(), evidence ...func(int, func())) {
	wireBytes := payload + 160
	var encodeNS int64
	if s.cfg.Causal {
		var decodeNS int64
		wireBytes, encodeNS, decodeNS = proposalFrame(payload, s.slots)
		backupExtra += decodeNS
	}
	var commits [orderReplicas]int
	var prepares [orderReplicas]int
	var accepted, prepared, notified [orderReplicas]bool
	needPrepare := orderQuorum - 1
	if s.cfg.NativeChain {
		needPrepare = orderQuorum
	}
	var advance func(int)
	sendVote := func(i int, kind string) {
		pid := orderPID + i
		msg := append([]byte(kind), tag[:]...)
		s.work(pid, "sign_"+kind, s.cost("sign_"+kind, 1), func() {
			sig := ed25519.Sign(s.keys[pid], msg)
			if !ed25519.Verify(s.keys[pid].Public().(ed25519.PublicKey), msg, sig) {
				panic("bad PBFT vote")
			}
			for j := range orderReplicas {
				peer := orderPID + j
				s.send(kind, pid, peer, 96, func() {
					s.work(peer, "verify_"+kind, s.cost("verify_"+kind, 1), func() {
						if kind == "prepare" {
							prepares[j]++
						} else {
							commits[j]++
						}
						advance(j)
					})
				})
			}
		})
	}
	advance = func(i int) {
		if accepted[i] && !prepared[i] && prepares[i] >= needPrepare {
			prepared[i] = true
			sendVote(i, "commit")
		}
		if !prepared[i] || commits[i] < orderQuorum || notified[i] {
			return
		}
		notified[i] = true
		applied := func() {
			if replicaCommitted != nil {
				replicaCommitted(i)
			}
			if i == 0 {
				s.work(orderPID, "verify_qc", s.cost("verify_root_confirmation", 1), done)
			}
		}
		if s.cfg.NativeChain {
			s.work(orderPID+i, "store_native_block_header_tip", chainAppendNS(payload), applied)
		} else {
			applied()
		}
	}
	afterEvidence := func(node int, f func()) {
		if len(evidence) > 0 {
			evidence[0](node, f)
		} else {
			f()
		}
	}
	afterEvidence(0, func() {
		s.work(orderPID, "validate_and_propose", encodeNS+verify+s.cost("sign_preprepare", 1), func() {
			broadcast()
			s.broadcastTime = s.net.now
			first := 0
			if !s.cfg.NativeChain {
				accepted[0] = true
				advance(0)
				first = 1
			}
			for j := first; j < orderReplicas; j++ {
				peer := orderPID + j
				s.send("PrePrepare", orderPID, peer, wireBytes, func() {
					onReceived := func() {
						s.work(peer, "validate_proposal", verify+backupExtra+s.cost("verify_preprepare", 1), func() { accepted[j] = true; sendVote(j, "prepare"); advance(j) })
					}
					if j == 0 {
						onReceived()
					} else {
						afterEvidence(j, onReceived)
					}
				})
			}
		})
	})
}
func (s *loadSim) trySlot() {
	if s.busy || s.pendingSeal || len(s.lReady)+len(s.uReady)+len(s.tReady)+len(s.foliumQueued) == 0 {
		return
	}
	if s.pgFeature("witness") && len(s.tReady)+len(s.uReady) == 0 && s.readyInputIndex(s.cfg.Batch, nil) < 0 {
		return
	}
	ready := s.net.now + s.cfg.SealNS
	// Once a window is ordered its successor binds the root of that window.
	// Queue its witnessed input for the same proposal that confirms the root.
	if s.cfg.Causal && s.name == "ours" && s.executing != nil && len(s.tReady) == 0 {
		return
	}
	if step := s.cfg.SlotPeriodNS; step > 0 {
		if !s.cfg.Causal {
			ready = (ready + step - 1) / step * step
		}
		if s.slots > 0 {
			tick := s.lastSlotStart + step
			// v1 checks its stage at the first timer expiry, then polls at 100 ms
			// while the proposal is in consensus. During construction a waiting
			// proposal may already have acquired the timer signal and waits on the lock.
			if s.cfg.NativeChain && tick >= s.broadcastTime && tick < s.leaderFree {
				const poll = int64(100_000_000)
				tick += ((s.leaderFree - tick + poll - 1) / poll) * poll
			}
			ready = max(ready, tick)
		}
	}
	if ready > s.net.now {
		s.pendingSeal = true
		s.net.at(ready, func() { s.pendingSeal = false; s.openSlot() })
		return
	}
	s.openSlot()
}

// The proposal owns the ordering lane from follower dispatch through quorum.
// In streaming mode dispatch was already completed when the slot opened.
func (s *loadSim) openSlot() {
	s.busy = true
	s.lastSlotStart = s.net.now
	if w := popLoad(&s.foliumQueued); w != nil {
		for _, id := range w.ids {
			s.firstDispatch[id] = s.net.now
		}
		w.proposed = s.net.now
		s.folium(w)
		return
	}
	s.beginSlot()
}
func (s *loadSim) release(w *loadWindow) {
	for k := range w.writes {
		if w.retain[k] {
			continue
		}
		if owner, ok := s.locks[k]; !ok || owner != w.id {
			panic("lost OC reservation")
		}
		delete(s.locks, k)
	}
}
func (s *loadSim) beginSlot() {
	roots := s.terminalCohorts()
	var updates []*loadWindow
	used := 0
	for _, t := range roots {
		if t.pairedUpdate != nil {
			updates = append(updates, t.pairedUpdate)
			used += len(t.pairedUpdate.accepted)
		}
	}
	for len(s.uReady) > 0 && (len(updates) == 0 || s.pgFeature("lists") && used+len(s.uReady[0].accepted) <= s.cfg.Batch) {
		u := popLoad(&s.uReady)
		updates = append(updates, u)
		used += len(u.accepted)
	}
	body := binary.BigEndian.AppendUint64(nil, uint64(s.slots))
	size := 0
	ns := int64(0)
	var backupExtra int64
	count := 0
	var inputs []*loadWindow
	var sameSlot *loadWindow
	if s.name == "Porygon" && s.cfg.SameSlotRelease && len(roots) > 0 {
		sameSlot = roots[0]
		if len(roots) > 1 {
			sameSlot = &loadWindow{writes: map[int]loadAccount{}}
		}
		for _, t := range roots {
			s.release(t)
			if len(roots) > 1 {
				for k, v := range t.writes {
					sameSlot.writes[k] = v
				}
			}
		}
	}
	for room := s.cfg.Batch; room > 0; {
		var l *loadWindow
		if s.pgFeature("joined") {
			l = s.collectPorygonList(sameSlot)
		} else {
			l = s.takeInput(room, sameSlot)
		}
		if l == nil {
			break
		}
		inputs = append(inputs, l)
		room -= len(l.ids)
		if s.name == "Porygon" {
			l.rejected = s.admit(l, sameSlot)
		} else {
			l.accepted = l.ids
		}
		g := l.witnessCount
		size += g*(32+quorum*65) + (len(l.ids)+7)/8
		ns += s.cost("verify_slot_contents_order_input", float64(g)/committees)
		body = append(body, 'L')
		body = append(body, l.auth[:]...)
		if s.pgFeature("indices") {
			// Position bits refer to all original IDs in witnessed block order.
			mask := make([]byte, (len(l.ids)+7)/8)
			pos := 0
			for i, id := range l.ids {
				if pos < len(l.rejected) && l.rejected[pos] == id {
					mask[i/8] |= 1 << uint(i%8)
					pos++
				}
			}
			if pos != len(l.rejected) {
				panic("unbound Porygon rejection index")
			}
			body = append(body, mask...)
		}
		for _, id := range l.accepted {
			body = binary.BigEndian.AppendUint32(body, uint32(id))
		}
		if len(inputs) == 1 {
			count++
		}
		if s.pgFeature("joined") || !s.pgFeature("lists") {
			break
		}
	}
	for _, u := range updates {
		if s.porygonStageRecords() {
			size += u.updateEvidence
		} else {
			size += u.evidence
		}
		ns += s.cost("verify_slot_contents_confirm_update_list", float64(len(u.accepted))/calibrationBatch)
		body = append(body, 'U')
		body = append(body, u.auth[:]...)
		body = append(body, encodeLoadWrites(u.writes)...)
	}
	if len(updates) > 0 {
		count++
	}
	if len(roots) > 0 {
		items := 0
		if !s.cfg.Causal || s.name != "Folium" {
			size += 64
		}
		for _, t := range roots {
			if s.cfg.Causal && s.name == "ours" {
				size += t.recordBytes
			} else if s.nativeFolium == nil {
				size += t.evidence
			}
			items += len(t.accepted)
		}
		if s.nativeFolium != nil {
			for _, t := range roots {
				block := s.nativeFolium.Blocks[t.id]
				size += block.BodyBytes
				backupExtra += block.ValidateNS
				body = append(body, block.Block[:]...)
			}
		}
		if !s.cfg.Causal || s.name == "Porygon" {
			ns += s.cost("replica_verify_checkpoint", math.Max(.1, float64(items)/calibrationBatch))
		}
		if s.cfg.Causal && s.name == "ours" {
			for _, r := range roots {
				body = append(body, r.voterRecords[0]...)
			}
		}
		body = append(body, 'T')
		body = append(body, roots[0].parent[:]...)
		body = append(body, roots[len(roots)-1].root[:]...)
		count++
	}
	ns += s.selectionNS
	s.selectionNS = 0
	s.slots++
	if count > 1 {
		s.joint++
	}
	tag := keccak256(body)
	var rewardVotes []foliumRewardVote
	publishRoots := func() {
		for _, t := range roots {
			t.qc = true
			if s.pool != nil && s.porygonStageRecords() && !s.pgFeature("witness") {
				s.notifyPorygonPool(t)
			}
			if s.cfg.FoliumContract && s.nativeFolium != nil {
				s.claimFoliumRewards(t, body, slices.Clone(rewardVotes))
			}
		}
		s.publish()
	}
	inlineArchive := s.cfg.VoterArchives && s.nativeFolium != nil && len(roots) > 0
	var localDurable func()
	if inlineArchive {
		if len(roots) != 1 {
			panic("more than one Folium block in a native proposal")
		}
		w := roots[0]
		localDurable = threshold(2, func() { w.durableAt = s.net.now; w.durable = true; s.publish() })
	}
	var replicaCommitted func(int)
	var localRootInstalled func()
	if s.cfg.ReplicaConfirmations && len(roots) > 0 {
		ready := threshold(2, publishRoots)
		localRootInstalled = ready
		receipts := threshold(orderQuorum, ready)
		replicaCommitted = func(node int) {
			pid := orderPID + node
			s.work(pid, "sign_publication_commit", s.cost("sign_commit", 1), func() {
				sig := ed25519.Sign(s.keys[pid], tag[:])
				s.send("CommitNotification", pid, publisherPID, len(tag)+len(sig), func() {
					if !ed25519.Verify(s.keys[pid].Public().(ed25519.PublicKey), tag[:], sig) {
						panic("invalid publication commit")
					}
					s.work(publisherPID, "verify_publication_commit", s.cost("verify_commit", 1), func() {
						if s.cfg.FoliumContract && s.nativeFolium != nil && len(rewardVotes) < orderQuorum {
							rewardVotes = append(rewardVotes, foliumRewardVote{node, sig})
						}
						receipts()
					})
				})
			})
			if inlineArchive {
				w := roots[0]
				if node == 0 {
					if s.committed.nodes[1] != w.parent || s.committed.install(w.writes) != w.root {
						panic("broken Folium ancestry")
					}
					w.leaderQCAt = s.net.now
					localRootInstalled()
				}
				if node < storeReplicas {
					block := s.nativeFolium.Blocks[w.id]
					s.work(pid, "archive_confirmed_block", block.ArchivePackNS+sampledStoreNS(archiveService, block.ArchiveBytes), func() {
						if node == 0 {
							w.localArchiveEnd = s.net.now
						}
						s.send("Receipt", pid, publisherPID, 96, func() { s.work(publisherPID, "verify_receipt", s.cost("verify_durable", 1), localDurable) })
					})
				}
			}
		}
	}
	s.pbft(tag, size, ns, backupExtra, replicaCommitted, func() {
		for _, t := range roots {
			t.broadcastAt = s.net.now
		}
	}, func() {
		for _, t := range roots {
			if !inlineArchive {
				if s.committed.nodes[1] != t.parent || s.committed.install(t.writes) != t.root {
					panic("broken checkpoint ancestry")
				}
				t.leaderQCAt = s.net.now
				if s.nativeFolium != nil && s.cfg.FoliumCommitArchive {
					s.replicateWindow(t, orderPID)
				}
			}
			if s.pool != nil {
				for k := range t.writes {
					s.pool.lastAccountQC[k] = s.net.now
				}
			}
			t.finalSlot = s.slots
			if s.name == "Porygon" && !s.cfg.SameSlotRelease {
				s.release(t)
			}
		}
		if len(roots) > 0 {
			if s.name == "Porygon" && s.cfg.SenderNonce {
				for _, t := range roots {
					s.wakeNonces(t)
				}
			}
			if localRootInstalled != nil {
				if !inlineArchive {
					localRootInstalled()
				}
			} else {
				s.send("RootConfirmation", orderPID, publisherPID, 32+orderQuorum*65, func() {
					s.work(publisherPID, "verify_qc", s.cost("verify_root_confirmation", 1), publishRoots)
				})
			}
		}
		for _, u := range updates {
			u.updateQC = s.net.now
			u.updateSlot = s.slots
			s.ownerUpdate(u)
		}
		for _, l := range inputs {
			reject := l.rejected
			l.inputQC = s.net.now
			l.inputSlot = s.slots
			if s.pool != nil {
				tr := pgInputTrace{ID: l.id, Slot: s.slots, Tx: len(l.accepted), Rejected: len(l.rejected), Blocks: l.witnessCount, QC: s.net.now}
				for _, id := range l.accepted {
					tx := s.input.tx[id]
					at := s.pool.readyAt[id]
					s.pool.orderWait[id] = s.lastSlotStart - at
					prev := max(s.pool.lastAccountQC[tx.from], s.pool.lastAccountQC[tx.to])
					if at <= 0 || at > s.lastSlotStart || prev > s.net.now {
						panic("invalid witnessed order")
					}
					if prev > at {
						tr.WitnessBeforePriorQC++
					}
					tr.LatestWitness = max(tr.LatestWitness, at)
				}
				s.pool.trace = append(s.pool.trace, tr)
			}
			if len(reject) > 0 && s.cfg.Retry == "retry" {
				s.send("RejectedIndices", orderPID, publisherPID, 8+4*len(reject), func() {
					s.scheduleRetry(reject)
				})
			}
			if len(l.accepted) == 0 {
				s.active--
				s.pump()
			} else if s.name == "ours" {
				if s.cfg.Causal {
					s.dispatchInputQC(l)
				}
				s.ordered = append(s.ordered, l)
				s.startOurs()
			} else if s.cfg.CrossPercent != nil {
				if s.pgFeature("proof") {
					s.pinPGInputs(l)
				}
				if s.pgFeature("witness") {
					s.pgReadForExecution(l, func() { s.executeMixedPorygon(l) })
				} else {
					s.executeMixedPorygon(l)
				}
			} else {
				s.execute(l)
			}
		}
		s.leaderFree = s.net.now
		s.busy = false
		s.trySlot()
	}, func(node int, next func()) {
		if s.cfg.Causal && len(inputs) > 0 {
			done := next
			next = func() {
				ready := threshold(len(inputs), done)
				for _, l := range inputs {
					l.inputMaterial[node].wait(ready)
				}
			}
		}
		if !s.cfg.Causal || s.name != "ours" || len(roots) == 0 {
			next()
			return
		}
		ready := threshold(len(roots), next)
		for _, r := range roots {
			r.verifier[node].wait(func() {
				if r.verifiedRoots[node] != r.root || !bytes.Equal(r.voterRecords[node], r.voterRecords[0]) {
					panic("voter root mismatch")
				}
				ready()
			})
		}
	})
}

// Model explicit client-side backoff. Transactions keep their original offered time.
func (s *loadSim) scheduleRetry(ids []int) {
	groups := map[int64][]int{}
	var delays []int64
	for _, id := range ids {
		delay := s.cfg.RetryDelayNS
		if s.cfg.RetryCapNS > 0 {
			for n := 0; n < s.retryCount[id] && delay < s.cfg.RetryCapNS; n++ {
				delay = min(2*delay, s.cfg.RetryCapNS)
			}
			s.retryCount[id]++
		}
		if _, ok := groups[delay]; !ok {
			delays = append(delays, delay)
		}
		groups[delay] = append(groups[delay], id)
	}
	slices.Sort(delays)
	for _, delay := range delays {
		pending := groups[delay]
		send := func() {
			s.send("Resubmit", publisherPID, storagePID, loadBytes(s.input, pending), func() {
				if s.nonces.lastRetryByID != nil {
					for _, id := range pending {
						s.nonces.lastRetryByID[id] = s.net.now
					}
				}
				if s.pgFeature("indices") {
					start := time.Now()
					retry := slices.Clone(pending)
					slices.Sort(retry)
					s.work(storagePID, "pack_resubmitted_indices", time.Since(start).Nanoseconds(), func() { s.witnessPGGroups(retry) })
					return
				}
				s.waiting = append(s.waiting, pending...)
				s.pump()
			})
		}
		if delay == 0 {
			send()
		} else {
			s.net.at(s.net.now+delay, send)
		}
	}
}

func loadBytes(in *loadInput, ids []int) int {
	if in.wire != nil {
		return in.wire.batchBytes(ids)
	}
	n := 0
	for _, id := range ids {
		n += in.tx[id].bytes
	}
	return n
}
func encodeLoadWrites(w map[int]loadAccount) []byte {
	keys := make([]int, 0, len(w))
	for k := range w {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	var data []byte
	for _, k := range keys {
		a := w[k]
		data = binary.BigEndian.AppendUint32(data, uint32(k))
		data = binary.BigEndian.AppendUint64(data, a.nonce)
		b := a.balance.Bytes()
		data = binary.BigEndian.AppendUint16(data, uint16(len(b)))
		data = append(data, b...)
	}
	return data
}
func (s *loadSim) startOurs() {
	if s.executing == nil && len(s.ordered) > 0 {
		s.executing = popLoad(&s.ordered)
		w := s.executing
		if s.cfg.Causal {
			if s.cfg.PrepareAfterCommit {
				w.inputMaterial[orderReplicas].wait(func() { s.prepareTaskInputs(w) })
			}
			w.planReady.wait(func() { s.executeCertified(w, w.preparedTasks) })
		} else {
			s.execute(w)
		}
	}
}
func (s *loadSim) publish() {
	for s.nextRoot < len(s.rootJobs) {
		w := s.rootJobs[s.nextRoot]
		if !w.qc || !w.durable {
			return
		}
		for _, id := range w.accepted {
			if s.completions[id] != 0 {
				panic("duplicate publication")
			}
			s.completions[id] = s.net.now
		}
		s.windows = append(s.windows, loadMark{s.net.now, len(w.accepted), w.id, "published"})
		if s.cfg.Causal && s.name == "ours" && w.storageRoot != w.root {
			panic("persisted and certified state roots differ")
		}
		if s.pool != nil && !s.porygonStageRecords() {
			s.notifyPorygonPool(w)
		}
		s.latestPublication = s.net.now
		s.nextRoot++
		if w.partsLeft != nil {
			*w.partsLeft--
		}
		if s.pgFeature("joined") {
			for _, id := range w.accepted {
				n := s.pool.creditByTx[id]
				*n--
				if *n == 0 {
					s.active--
				}
			}
		} else if w.partsLeft == nil || *w.partsLeft == 0 {
			s.active--
		}
		if s.name == "ours" {
			if s.executing != w {
				panic("incorrect execution parent")
			}
			s.executing = nil
			s.startOurs()
		}
		s.pump()
	}
}
func (s *loadSim) candidate(w *loadWindow) {
	// Check the actual terminal versions against this proposal's serial transition.
	audit := map[int]loadAccount{}
	for _, id := range w.accepted {
		t := s.input.tx[id]
		before := stateAt(s.staged.accounts, audit, t.from)
		s.checkNonce(id, before)
		audit[t.from] = loadDebit(before, t.amount)
		audit[t.to] = loadCredit(stateAt(s.staged.accounts, audit, t.to), t.amount)
	}
	if len(audit) != len(w.writes) {
		panic("incomplete published change set")
	}
	for k, a := range audit {
		b, ok := w.writes[k]
		if !ok || a.nonce != b.nonce || a.balance.Cmp(b.balance) != 0 {
			panic("published state differs from serial input")
		}
	}
	w.parent = s.staged.nodes[1]
	w.root = s.staged.install(w.writes)
	s.rootJobs = append(s.rootJobs, w)
	if s.cfg.Causal && s.name == "ours" {
		// The leader already has the authenticated complete record. The storage
		// service installs and archives independently; publication joins both.
		s.enqueue(&s.tReady, w)
		return
	}
	source := orderPID
	if s.name == "ours" {
		source = storagePID
	}
	scale := math.Max(.05, float64(len(w.accepted))/calibrationBatch)
	checkpoint := s.cost("make_checkpoint", scale)
	if s.nativeFolium != nil {
		if s.cfg.Causal {
			checkpoint = s.nativeFolium.Blocks[w.id].SealNS
		} else {
			checkpoint += s.nativeFolium.Blocks[w.id].SealNS
		}
	}
	s.work(source, "make_checkpoint", checkpoint, func() {
		recordSize := w.evidence + 64
		if s.cfg.Causal && s.name == "ours" {
			recordSize = w.recordBytes
		}
		if s.cfg.Causal && s.name == "Folium" {
			w.sealed = s.net.now
		}
		ready := func() {
			if s.cfg.CrossPercent != nil && s.name == "Porygon" {
				w.rootReceived = true
				s.flushMixedRoots()
			} else if s.nativeFolium != nil && s.cfg.FoliumAtProposal {
				s.tReady = append(s.tReady, w)
				s.beginSlot()
			} else {
				s.enqueue(&s.tReady, w)
			}
		}
		if s.porygonStageRecords() {
			ready() // The ordering leader just built this record on its own CPU.
		} else {
			s.send("RootRecord", source, orderPID, recordSize, ready)
		}
		if s.nativeFolium == nil || !s.cfg.FoliumCommitArchive {
			s.replicateWindow(w, source)
		}
	})
}

func (s *loadSim) replicateWindow(w *loadWindow, source int) {
	scale := math.Max(.05, float64(len(w.accepted))/calibrationBatch)
	archiveBytes := w.evidence + 96
	if s.porygonStageRecords() {
		// Archive the actual state values alongside the final root certificates.
		// For a cross checkpoint the signed U already contains these values.
		if w.route == "cross" {
			archiveBytes += w.updateEvidence
		} else {
			archiveBytes += len(encodeLoadWrites(w.writes))
		}
	}
	if s.nativeFolium != nil {
		archiveBytes += s.nativeFolium.Blocks[w.id].BodyBytes
	}
	acks := threshold(2, func() { w.durableAt = s.net.now; w.durable = true; s.publish() })
	for r := range storeReplicas {
		pid := storagePID + r
		if s.cfg.VoterArchives {
			pid = orderPID + r
		}
		persist := s.cost("persist_and_sign", 1)
		if s.cfg.VoterArchives {
			persist = sampledStoreNS(archiveService, archiveBytes) + s.cost("sign_commit", 1)
		}
		s.send("Replicate", source, pid, archiveBytes, func() {
			service := persist
			// The certified source already verified the material and
			// assembled the root. Every other replica must recover it.
			if !(s.name == "ours" && s.cfg.Causal && source == storagePID && pid == source) {
				service += s.cost("replica_verify_checkpoint_store", scale)
			}
			s.work(pid, "recover_and_fsync", service, func() {
				issue := func() {
					s.send("Receipt", pid, publisherPID, 96, func() { s.work(publisherPID, "verify_receipt", s.cost("verify_durable", 1), acks) })
				}
				if s.cfg.PauseHandoffNS > 0 && w.id == s.cfg.PauseWindow {
					s.net.at(s.net.now+s.cfg.PauseHandoffNS, issue)
				} else {
					issue()
				}
			})
		})
	}
}
