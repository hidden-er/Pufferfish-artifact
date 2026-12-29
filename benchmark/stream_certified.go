package main

import (
	"crypto/ed25519"
	"encoding/binary"
	"math"
	"math/big"
	"time"

	"vldb2027/benchmark/takeover"
)

func (s *loadSim) roster(first, count int) takeover.Roster {
	r := takeover.Roster{}
	for pid := first; pid < first+count; pid++ {
		r[pid] = s.keys[pid].Public().(ed25519.PublicKey)
	}
	return r
}

// Immutable task identities bind the confirmed input, parent, assignment,
// dependencies, tree cut, and the single registered alternate roster.
func taskScope(w *loadWindow, parent digest, g int) []byte {
	data := append([]byte("pufferfish/task/v2"), w.auth[:]...)
	data = append(data, parent[:]...)
	data = append(data, w.planHash[:]...)
	data = binary.BigEndian.AppendUint64(data, uint64(w.id))
	return binary.BigEndian.AppendUint32(data, uint32(g))
}

func (s *loadSim) taskVerifier(scope digest, lane int) takeover.Verifier {
	backup := (lane + 1) % committees
	return takeover.Verifier{
		Task:    takeover.Task{Scope: scope, Backup: uint32(backup)},
		Primary: s.roster(lane*members, members), Replacement: s.roster(backup*members, members),
		Authority: s.roster(orderPID, orderReplicas), Threshold: quorum, ControlThreshold: orderQuorum,
	}
}

type signedTaskOutput struct {
	header, material []byte
	id               digest
	report           edgeReport
	sigs             takeover.Proof
	origin           int
}

func (s *loadSim) measured(start time.Time) int64 {
	return time.Since(start).Nanoseconds()
}

// Signed transfer reports and their projections use the same fixed-width
// record. The trace's entire funded supply fits in 96 bits.
const balanceBytes = 12
const versionBytes = 4 + 8 + balanceBytes

func appendVersion(dst []byte, k int, a loadAccount) []byte {
	if k < 0 || uint64(k) > math.MaxUint32 || a.balance.Sign() < 0 || a.balance.BitLen() > 8*balanceBytes {
		panic("version outside the transfer record domain")
	}
	dst = binary.BigEndian.AppendUint32(dst, uint32(k))
	dst = binary.BigEndian.AppendUint64(dst, a.nonce)
	var b [balanceBytes]byte
	return append(dst, a.balance.FillBytes(b[:])...)
}

func readVersion(record []byte, key int) loadAccount {
	if len(record) != versionBytes || int(binary.BigEndian.Uint32(record)) != key {
		panic("incorrect signed version slot")
	}
	return loadAccount{new(big.Int).SetBytes(record[12:]), binary.BigEndian.Uint64(record[4:12])}
}

func mergeCertified(leaves int, values map[int]loadAccount, cuts map[int]digest, old func(int) digest) (digest, int, int) {
	dirty := map[int]bool{}
	for k := range values {
		for pos := leaves + k; pos >= 1 && !dirty[pos]; pos /= 2 {
			dirty[pos] = true
		}
	}
	n, p := 0, 0
	var build func(int) digest
	build = func(pos int) digest {
		if hash, ok := cuts[pos]; ok {
			return hash
		}
		if !dirty[pos] {
			return old(pos)
		}
		if pos >= leaves {
			n++
			return loadLeaf(pos-leaves, values[pos-leaves])
		}
		p++
		return parentHash(build(2*pos), build(2*pos+1))
	}
	root := build(1)
	return root, n, p
}

func (s *loadSim) executeCertified(w *loadWindow, tasks []loadTask) {
	if len(w.accepted) != len(w.ids) {
		panic("confirmed input differs from prepared input")
	}
	for i, id := range w.accepted {
		if w.ids[i] != id {
			panic("confirmed order differs from prepared order")
		}
	}
	for _, t := range tasks {
		w.taskCounts[t.lane] += len(t.ids)
		w.delegatedRoots += len(t.boundary.roots)
	}
	base := s.committed
	root := base.nodes[1]
	active := len(tasks)
	stored := make([]*checkedTask, active)
	var voter [orderReplicas][]*checkedTask
	for m := range orderReplicas {
		voter[m] = make([]*checkedTask, active)
	}
	var installBytes, materialBytes int
	// The order record commits to evidence. Each voter independently receives the
	// evidence and checks the root before voting; dissemination can begin at input QC.

	lastTask := make(map[int]int)
	taskOf := make(map[int]int, len(w.accepted))
	for g, t := range tasks {
		for _, id := range t.ids {
			taskOf[id] = g
		}
	}
	changed := map[int]bool{}
	for _, id := range w.accepted {
		tx := s.input.tx[id]
		changed[tx.from] = true
		changed[tx.to] = true
		lastTask[tx.from], lastTask[tx.to] = taskOf[id], taskOf[id]
	}
	var proofNodes [orderReplicas]map[int]digest
	var evidence [orderReplicas]func()
	for m := range orderReplicas {
		evidence[m] = threshold(2+active, func() {
			at := time.Now()
			cuts := map[int]digest{}
			values := map[int]loadAccount{}
			checkTaskLinks(voter[m])
			for g, o := range voter[m] {
				if o == nil {
					continue
				}
				for pos, h := range o.newRoots {
					if proofNodes[m][pos] != o.oldRoots[pos] {
						panic("wrong authenticated old subtree")
					}
					cuts[pos] = h
				}
				for k, v := range o.values {
					if lastTask[k] == g {
						values[k] = v
					}
				}
			}
			r, _, _ := mergeCertified(base.leaves, values, cuts, func(pos int) digest {
				v, ok := proofNodes[m][pos]
				if !ok {
					panic("missing root verification branch")
				}
				return v
			})
			w.verifiedRoots[m] = r
			record, _ := certifiedRootRecord(w, root, r, voter[m])
			s.work(orderPID+m, "reconstruct_proposal_root", s.measured(at), func() {
				w.voterRecords[m] = record
				w.verifier[m].set()
				if m == 0 {
					w.writes = values
					w.recordBytes = len(record)
					s.candidate(w)
					if r != w.root {
						panic("sorter root differs from serial reference")
					}
				}
			})
		})
	}
	for m := range orderReplicas {
		w.voterPlan[m].wait(evidence[m])
	}
	queueBoundary := func() {
		at := time.Now()
		cuts := map[int]bool{}
		for _, t := range tasks {
			for _, pos := range t.boundary.roots {
				cuts[pos] = true
			}
		}
		frontier := newRootFrontier(base.leaves, changed, cuts)
		bundle := frontier.encode(base)
		proofWork := time.Since(at).Nanoseconds()
		w.boundaryProofBytes = len(bundle)
		s.work(storagePID, "open_order_evidence", proofWork, func() {
			for m := range orderReplicas {
				pid := orderPID + m
				s.send("RootBoundaryProof", storagePID, pid, len(bundle), func() {
					at := time.Now()
					nodes, err := frontier.verify(bundle, root)
					if err != nil {
						panic(err)
					}
					proofNodes[m] = nodes
					s.work(pid, "verify_boundary_proof", s.measured(at), evidence[m])
				})
			}
		})
	}
	received := threshold(active, func() {
		at := time.Now()
		cuts := map[int]digest{}
		writes := map[int]loadAccount{}
		checkTaskLinks(stored)
		w.evidence, w.material = installBytes, materialBytes
		for g, o := range stored {
			if o == nil {
				continue
			}
			for k, v := range o.values {
				if lastTask[k] == g {
					writes[k] = v
				}
			}
			for pos, h := range o.newRoots {
				if base.nodes[pos] != o.oldRoots[pos] {
					panic("wrong installed parent")
				}
				cuts[pos] = h
			}
		}
		derived, _, _ := mergeCertified(base.leaves, writes, cuts, func(pos int) digest { return base.nodes[pos] })
		s.work(storagePID, "assemble_state_root", s.measured(at), func() {
			w.storageRoot = derived
			s.replicateWindow(w, storagePID)
		})
	})
	s.dispatchGraph(w, tasks, queueBoundary, func(g int, o *signedTaskOutput, v takeover.Verifier) {
		t := &tasks[g]
		validate := func() (checkedTask, int) {
			if s.cfg.Grouping == "components" {
				return checkFullReport(o.header, o.sigs, v, w, g, t, root, s.input)
			}
			decoded := decodeTaskReport(o.header, w, g, t, root, o.id, s.input, true)
			_, id, hashed := commitReport(t, o.header, decoded.values, false)
			if id != o.id || !v.Verify(id, o.sigs, nil) {
				panic("invalid full task certificate")
			}
			return decoded, hashed
		}
		reportBytes := len(o.header) + proofSizeBytes(o.sigs)
		for m := range orderReplicas {
			pid := orderPID + m
			s.send("TaskEvidence", o.origin, pid, reportBytes, func() {
				at := time.Now()
				decoded, _ := validate()
				voter[m][g] = &decoded
				s.work(pid, "verify_task_evidence", s.measured(at), evidence[m])
			})
		}
		size := reportBytes + len(o.material)
		s.send("CertifiedWrites", o.origin, storagePID, size, func() {
			at := time.Now()
			decoded, _ := validate()
			stored[g] = &decoded
			if len(o.material) != streamNodeBytes*len(t.boundary.nodes) {
				panic("incomplete node package")
			}
			for j, pos := range t.boundary.nodes {
				record := o.material[j*streamNodeBytes:][:streamNodeBytes]
				if int(binary.BigEndian.Uint32(record)) != pos {
					panic("wrong install position")
				}
				if h, ok := decoded.newRoots[pos]; ok && digest(record[4:]) != h {
					panic("wrong installed subtree")
				}
			}
			if keccak256(o.material) != decoded.materialID {
				panic("invalid install material")
			}
			installBytes += size
			materialBytes += len(o.material)
			s.work(storagePID, "verify_install", s.measured(at), received)
		})
	})
}

func certifiedRootRecord(w *loadWindow, parent, newRoot digest, tasks []*checkedTask) ([]byte, int) {
	manifest := make([]byte, 0, 68*len(tasks))
	for g, c := range tasks {
		if c == nil {
			continue
		}
		manifest = binary.BigEndian.AppendUint32(manifest, uint32(g))
		manifest = append(manifest, c.id[:]...)
		manifest = append(manifest, c.materialID[:]...)
	}
	h := keccak256(manifest)
	data := binary.BigEndian.AppendUint64(make([]byte, 0, 8+5*32), uint64(w.id))
	for _, d := range []digest{w.auth, parent, newRoot, w.planHash, h} {
		data = append(data, d[:]...)
	}
	return data, len(manifest)
}

func planNotice(w *loadWindow, plan digest) []byte {
	msg := binary.BigEndian.AppendUint64([]byte("pufferfish/ordered-plan/v1"), uint64(w.id))
	msg = append(msg, w.auth[:]...)
	return append(msg, plan[:]...)
}

// Each replica attests its independently derived digest after input finality.
// A recipient can activate a prefetched plan only with matching signed notices.
func (s *loadSim) dispatchInputQC(w *loadWindow) {
	if w.orderSentAt != 0 || w.inputQC == 0 {
		return
	}
	var votes [committees * members]func()
	// A late plan can be derived after the input QC. Its first approval
	// always follows preparation, so the active lanes are known here.
	var active []int
	for m := range orderReplicas {
		w.approvalReady[m].wait(func() {
			if active == nil {
				for _, t := range w.preparedTasks {
					first := t.lane * members
					if votes[first] != nil {
						continue
					}
					for i := range members {
						pid := first + i
						votes[pid] = threshold(orderQuorum, w.orderMemberReady[t.lane][i].set)
						active = append(active, pid)
					}
				}
			}
			pid := orderPID + m
			at := time.Now()
			msg := planNotice(w, w.derivedPlan[m])
			sig := ed25519.Sign(s.keys[pid], msg)
			s.work(pid, "sign_ordered_plan", time.Since(at).Nanoseconds(), func() {
				if w.orderSentAt == 0 {
					w.orderSentAt = s.net.now
				}
				for _, dst := range active {
					s.send("OrderedBatch", pid, dst, len(msg)+len(sig), func() {
						at := time.Now()
						if !ed25519.Verify(s.keys[pid].Public().(ed25519.PublicKey), planNotice(w, w.planHash), sig) {
							panic("ordered plan does not match storage assignment")
						}
						s.work(dst, "verify_input_qc", time.Since(at).Nanoseconds(), votes[dst])
					})
				}
			})
		})
	}
}

func checkTaskLinks(reports []*checkedTask) {
	for _, r := range reports {
		if r == nil {
			continue
		}
		for g, id := range r.predecessors {
			if reports[g] == nil || reports[g].id != id {
				panic("inconsistent predecessor in received task certificates")
			}
		}
	}
}

type checkedTask struct {
	predecessors       map[int]digest
	id                 digest
	values             map[int]loadAccount
	oldRoots, newRoots map[int]digest
	materialID         digest
}

// Reconstruct authenticated values at the receiving role from the signed bytes.
func readTaskReport(data []byte, w *loadWindow, g int, t *loadTask, root digest, id digest, in *loadInput) checkedTask {
	return decodeTaskReport(data, w, g, t, root, id, in, false)
}

func decodeTaskReport(data []byte, w *loadWindow, g int, t *loadTask, root digest, id digest, in *loadInput, reuse bool) checkedTask {
	take := func(n int) []byte {
		if len(data) < n {
			panic("truncated task report")
		}
		part := data[:n]
		data = data[n:]
		return part
	}
	word := func() int { return int(binary.BigEndian.Uint32(take(4))) }
	if digest(take(32)) != w.auth || digest(take(32)) != root || digest(take(32)) != w.planHash || binary.BigEndian.Uint64(take(8)) != uint64(w.id) || word() != g {
		panic("task report scope mismatch")
	}
	c := checkedTask{id: id, predecessors: map[int]digest{}, values: map[int]loadAccount{}, oldRoots: map[int]digest{}, newRoots: map[int]digest{}}
	for _, p := range t.preds {
		c.predecessors[p] = digest(take(32))
	}

	for _, id := range t.ids {
		if word() != id {
			panic("task transaction coverage mismatch")
		}
		tx := in.tx[id]
		for _, k := range [2]int{tx.from, tx.to} {
			record := take(versionBytes)
			if reuse {
				// Check every wire slot, reusing only this decoder's own
				// final-value buffer for a key overwritten in the task.
				if int(binary.BigEndian.Uint32(record)) != k {
					panic("incorrect signed version slot")
				}
				if a, ok := c.values[k]; ok {
					a.balance.SetBytes(record[12:])
					a.nonce = binary.BigEndian.Uint64(record[4:12])
					c.values[k] = a
					continue
				}
			}
			c.values[k] = readVersion(record, k)
		}
	}
	for _, pos := range t.boundary.roots {
		if word() != pos {
			panic("incorrect certified subtree")
		}
		c.oldRoots[pos] = digest(take(32))
		c.newRoots[pos] = digest(take(32))
	}
	c.materialID = digest(take(32))
	if len(data) != 0 {
		panic("trailing task report")
	}
	return c
}

// Canonical public planning profile and assignment. Transaction declarations
// fix the version slots, so predecessor IDs and cut roots suffice on the wire.
func (s *loadSim) encodeTaskPlan(tasks []loadTask) []byte {
	data := []byte("pufferfish/plan/v1")
	if s.cfg.Grouping == "components" {
		data = []byte("pufferfish/plan/r1")
	}
	for _, n := range []int64{int64(s.cfg.TaskCapacity), int64(s.staged.leaves), s.cfg.LinkBPS, s.cfg.StorageBPS, s.cfg.PropagationNS} {
		data = binary.BigEndian.AppendUint64(data, uint64(n))
	}
	c := s.costs
	for _, x := range []float64{c.LeafNS, c.ParentNS, c.DigestNSPerByte, c.WorkerOtherNSPerByte, c.StoreOtherNSPerByte, s.service["verify_vote"][s.cfg.Cost]} {
		data = binary.BigEndian.AppendUint64(data, math.Float64bits(x))
	}
	for g, t := range tasks {
		data = binary.BigEndian.AppendUint32(data, uint32(g))
		data = append(data, byte(t.lane), byte((t.lane+1)%committees))
		for _, list := range [][]int{t.ids, t.preds, t.boundary.roots} {
			data = binary.BigEndian.AppendUint32(data, uint32(len(list)))
			for _, v := range list {
				data = binary.BigEndian.AppendUint32(data, uint32(v))
			}
		}
	}
	return data
}

// A paired precomputed-plan control excludes assignment search at both
// policies. It still charges encoding, hashing, distribution and signatures.
// The normal clock charges each role's own search exactly once.
func (s *loadSim) planningWork(w *loadWindow, role int, search int64, encodedAt time.Time) int64 {
	encode := s.measured(encodedAt)
	w.schedule.SearchNS[role] = search
	if s.cfg.PrecomputedPlan {
		return encode
	}
	w.schedule.ChargedSearchNS[role] = search
	return search + encode
}

// Normal preparation overlaps ordering. The late-preparation control delays
// both the storage planner and the replicas until the same release point.
func (s *loadSim) prepareTaskInputs(w *loadWindow) {
	w.prepAt = s.net.now
	start := time.Now()
	tasks := s.scheduleWindow(w)
	search := time.Since(start).Nanoseconds()
	s.depthSum += w.schedule.Depth
	s.edgeSum += w.schedule.Edges
	encodedAt := time.Now()
	data := s.encodeTaskPlan(tasks)
	w.planHash = keccak256(data)

	w.preparedTasks = tasks
	s.work(storagePID, "derive_plan", s.planningWork(w, 0, search, encodedAt), func() {
		w.planAt = s.net.now
		sendPlan := func(pid int, done func()) {
			s.send("TaskPlan", storagePID, pid, len(data), func() {
				at := time.Now()
				if keccak256(data) != w.planHash {
					panic("wrong task assignment")
				}
				s.work(pid, "verify_plan_digest", s.measured(at), done)
			})
		}
		var byGroup [committees][committees][]int
		var ready [committees][members]func()
		active := 0
		var used [committees]bool
		for _, t := range tasks {
			g := t.lane
			if !used[g] {
				active++
				used[g] = true
			}
			for _, id := range t.ids {
				src := s.ingressLeader(id)
				byGroup[src][g] = append(byGroup[src][g], id)
			}
		}
		all := threshold(active*members, func() { w.completedPrep = s.net.now })
		for g := range committees {
			if !used[g] {
				continue
			}
			count := 1
			for src := range byGroup {
				if len(byGroup[src][g]) > 0 {
					count++
				}
			}
			for m := range members {
				ready[g][m] = threshold(count, func() { w.inputsReady[g][m].set(); all() })
			}
		}
		for src := range committees {
			if len(w.groups[src]) == 0 && !used[src] {
				continue
			}
			for m := range members {
				pid := src*members + m
				sendPlan(pid, func() {
					if used[src] {
						ready[src][m]()
					}
					if len(w.groups[src]) == 0 {
						return
					}
					w.originalAt[src][m].wait(func() {
						for g, ids := range byGroup[src] {
							if len(ids) == 0 {
								continue
							}
							if g == src {
								ready[g][m]()
								continue
							}
							s.send("WitnessedTransactions", pid, g*members+m, loadBytes(s.input, ids), ready[g][m])
						}
					})
				})
			}
		}
		w.planReady.set()
	})
	for m := range orderReplicas {
		w.plannerInput[m].wait(func() {
			at := time.Now()
			tasks := s.scheduleForRole(&loadWindow{ids: w.ids}, 1+m)
			search := time.Since(at).Nanoseconds()
			encodedAt := time.Now()
			local := s.encodeTaskPlan(tasks)
			w.derivedPlan[m] = keccak256(local)
			s.work(orderPID+m, "derive_ordered_plan", s.planningWork(w, 1+m, search, encodedAt), func() {
				w.voterPlan[m].set()
				w.approvalReady[m].set()
			})
		})
	}
}
