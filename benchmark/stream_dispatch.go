package main

import (
	"crypto/ed25519"
	"encoding/binary"
	"time"

	"vldb2027/benchmark/takeover"
)

type deliveryState struct {
	verifier takeover.Verifier
	progress takeover.Progress
	gates    [members]func()
	inputs   [members]map[int]checkedTask
}

func (s *loadSim) dispatchGraph(w *loadWindow, tasks []loadTask, queueBoundary func(), deliver func(int, *signedTaskOutput, takeover.Verifier)) {
	states := make([]deliveryState, len(tasks))
	base := s.committed
	root := base.nodes[1]
	at := time.Now()
	for g, t := range tasks {
		data := taskScope(w, root, g)
		states[g].verifier = s.taskVerifier(keccak256(data), t.lane)
	}

	// Only the joint policy can authenticate an edge opening.
	consume := func(g, edge, m, lane int, r versionDelivery) {
		t := &tasks[g]
		child := t.succ[edge]
		pid := lane*members + m
		at := time.Now()
		input, _ := r.check(states[g].verifier, edge, t)
		s.work(pid, "verify_predecessor", s.measured(at), func() {
			states[child].inputs[m][g] = input
			states[child].gates[m]()
		})
	}
	start := func(g int) {
		t := &tasks[g]
		state := &states[g]
		lane := t.lane
		leader := lane * members
		startAt := time.Now()
		keys, wire := snapshotBundle(base, t.openingKeys)
		openNS := time.Since(startAt).Nanoseconds()
		voters := takeover.Proof{}
		var canonical *signedTaskOutput
		vote := func(pid int, o *signedTaskOutput, sig []byte) {
			at := time.Now()
			msg := state.verifier.Vote(o.id, false)
			if pid/members != lane || !ed25519.Verify(s.keys[pid].Public().(ed25519.PublicKey), msg, sig) {
				panic("bad task vote")
			}
			s.work(leader, "verify_vote", time.Since(at).Nanoseconds(), func() {
				if canonical == nil {
					canonical = o
				}
				if o.id != canonical.id {
					panic("inconsistent task result")
				}
				if len(voters) >= quorum || voters[pid] != nil {
					return
				}
				voters[pid] = sig
				if len(voters) != quorum {
					return
				}
				fresh, err := state.progress.AcceptVerified(o.id)
				if err != nil {
					panic(err)
				}
				if !fresh {
					return
				}
				canonical.origin, canonical.sigs = leader, voters
				if s.cfg.Grouping == "components" {
					// No edge commitments. The producer must first assemble a
					// certificate for the entire report. Send once per receiver.
					for _, child := range t.succ {
						for m := range members {
							dst := tasks[child].lane*members + m
							size := len(canonical.header) + proofSizeBytes(voters)
							s.send("PredecessorResult", leader, dst, size, func() {
								at := time.Now()
								input, _ := checkFullReport(canonical.header, voters, state.verifier, w, g, t, root, s.input)
								s.work(dst, "verify_predecessor", s.measured(at), func() {
									states[child].inputs[m][g] = input
									states[child].gates[m]()
								})
							})
						}
					}
				}
				deliver(g, canonical, state.verifier)
			})
		}
		type inbox struct {
			r    versionDelivery
			sent bool
		}
		var inboxes [][members]inbox
		if s.cfg.Grouping != "components" {
			inboxes = make([][members]inbox, len(t.succ))
		}
		project := func(pid int, o *signedTaskOutput, sig []byte) {
			for edge, child := range t.succ {
				dst := tasks[child].lane
				// Each vote carries the digest. The designated sender also
				// carries the opening for this edge.
				size := 32 + 65
				if pid == leader {
					size += len(o.report.commitments) + len(o.report.versions[edge])
				}
				for m := range members {
					s.send("PredecessorResult", pid, dst*members+m, size, func() {
						b := &inboxes[edge][m]
						if b.sent {
							return
						}
						if b.r.votes == nil {
							b.r.votes = takeover.Proof{}
							b.r.id = o.id
						}
						if b.r.id != o.id {
							panic("conflicting version votes")
						}
						if pid == leader {
							b.r.commitments = o.report.commitments
							b.r.versions = o.report.versions[edge]
						}
						if len(b.r.votes) < quorum {
							b.r.votes[pid] = sig
						}
						if b.r.commitments != nil && len(b.r.votes) == quorum {
							b.sent = true
							consume(g, edge, m, dst, b.r)
						}
					})
				}
			}
		}
		for m := range members {
			pid := leader + m
			state.inputs[m] = make(map[int]checkedTask, len(t.preds))
			state.gates[m] = threshold(3+len(t.preds), func() {
				if w.firstExecution == 0 {
					w.firstExecution = s.net.now
				}
				at := time.Now()
				o, _, _ := s.computeTask(w, g, t, keys, wire, root, state.inputs[m], pid == leader)
				sig := ed25519.Sign(s.keys[pid], state.verifier.Vote(o.id, false))
				ns := s.measured(at)
				s.work(pid, "execute_and_sign", ns, func() {
					if s.cfg.Grouping != "components" {
						project(pid, o, sig)
					}
					s.send("Vote", pid, leader, len(sig)+len(o.id), func() { vote(pid, o, sig) })
				})
			})
		}
		s.work(storagePID, "open_snapshot", openNS, func() {
			for m := range members {
				s.send("Openings", storagePID, leader+m, len(wire), state.gates[m])
			}
		})
	}
	s.work(storagePID, "bind_task_scopes", s.measured(at), func() {
		var grouped [committees][]int
		for g, t := range tasks {
			start(g)
			grouped[t.lane] = append(grouped[t.lane], g)
		}
		// Queue behind every snapshot opening on the same storage CPU.
		queueBoundary()
		for lane, group := range grouped {
			if len(group) == 0 {
				continue
			}
			for m := range members {
				ready := func() {
					for _, g := range group {
						states[g].gates[m]()
					}
				}
				w.inputsReady[lane][m].wait(ready)
				w.orderMemberReady[lane][m].wait(ready)
			}
		}
	})
}

func (s *loadSim) computeTask(w *loadWindow, g int, t *loadTask, keys []int, wire []byte, root digest, inputs map[int]checkedTask, send bool) (*signedTaskOutput, int, int) {
	base := s.committed
	initial, old, err := readSnapshotBundle(keys, wire, base.leaves, root)
	if err != nil {
		panic(err)
	}
	for k, p := range t.initialFrom {
		v, ok := inputs[p].values[k]
		if !ok {
			panic("missing certified version")
		}
		initial[k] = v
	}
	o := newTaskOutput(len(t.ids), len(t.preds), &t.boundary)
	values := map[int]loadAccount{}
	o.header = append(o.header, w.auth[:]...)
	o.header = append(o.header, root[:]...)
	o.header = append(o.header, w.planHash[:]...)
	o.header = binary.BigEndian.AppendUint64(o.header, uint64(w.id))
	o.header = binary.BigEndian.AppendUint32(o.header, uint32(g))
	for _, p := range t.preds {
		pred := inputs[p]
		o.header = append(o.header, pred.id[:]...)
	}
	for _, id := range t.ids {
		tx := s.input.tx[id]
		before, ok := initial[tx.from]
		if !ok {
			panic("missing debit opening")
		}
		s.checkNonce(id, before)
		// Only reuse balances produced locally. Parent and predecessor
		// accounts remain immutable, including for a self-transfer.
		o.header = binary.BigEndian.AppendUint32(o.header, uint32(id))
		var a loadAccount
		if s.cfg.Grouping == "" && values[tx.from].balance != nil {
			if before.balance.Cmp(tx.amount) < 0 {
				panic("unfunded load transaction")
			}
			a = before
			a.balance.Sub(a.balance, tx.amount)
			a.nonce++
		} else {
			a = loadDebit(before, tx.amount)
		}
		o.header = appendVersion(o.header, tx.from, a)
		initial[tx.from] = a
		before, ok = initial[tx.to]
		if !ok {
			panic("missing credit opening")
		}
		var b loadAccount
		if s.cfg.Grouping == "" && values[tx.to].balance != nil {
			b = before
			b.balance.Add(b.balance, tx.amount)
		} else {
			b = loadCredit(before, tx.amount)
		}
		initial[tx.to] = b
		values[tx.from], values[tx.to] = a, b
		o.header = appendVersion(o.header, tx.to, b)
	}
	nLeaves := o.appendMaterial(&t.boundary, values, old, base.leaves)
	if s.cfg.Grouping == "components" {
		o.id = keccak256(o.header)
		return o, nLeaves, len(o.header) + len(o.material)
	}
	var hashed int
	o.report, o.id, hashed = commitReport(t, o.header, values, send)
	return o, nLeaves, hashed + len(o.material)
}

func newTaskOutput(count, predecessors int, boundary *taskPlan) *signedTaskOutput {
	return &signedTaskOutput{
		header:   make([]byte, 0, 140+32*predecessors+(4+2*versionBytes)*count+streamRootBytes*len(boundary.roots)),
		material: make([]byte, 0, streamNodeBytes*len(boundary.nodes)),
	}
}

func (o *signedTaskOutput) appendMaterial(boundary *taskPlan, values map[int]loadAccount, old map[int]digest, leaves int) int {
	nodes := taskNodes(*boundary, values, old, leaves)
	nLeaves := 0
	for _, pos := range boundary.nodes {
		o.material = binary.BigEndian.AppendUint32(o.material, uint32(pos))
		h := nodes[pos]
		o.material = append(o.material, h[:]...)
		if pos >= leaves {
			nLeaves++
		}
	}
	for _, pos := range boundary.roots {
		o.header = binary.BigEndian.AppendUint32(o.header, uint32(pos))
		from, to := old[pos], nodes[pos]
		o.header = append(o.header, from[:]...)
		o.header = append(o.header, to[:]...)
	}
	materialID := keccak256(o.material)
	o.header = append(o.header, materialID[:]...)
	return nLeaves
}

// The reference authenticates all transaction outcomes before any key
// can be used. The only wire inputs are the uncut report and its signatures.
func checkFullReport(body []byte, votes takeover.Proof, v takeover.Verifier, w *loadWindow,
	g int, task *loadTask, root digest, in *loadInput) (checkedTask, int) {
	id := keccak256(body)
	if !v.Verify(id, votes, nil) {
		panic("invalid full-report certificate")
	}
	return readTaskReport(body, w, g, task, root, id, in), len(body)
}
