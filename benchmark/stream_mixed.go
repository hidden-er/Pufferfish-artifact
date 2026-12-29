package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"maps"
	"math"
	"math/bits"
	"time"
)

func (s *loadSim) porygonStageRecords() bool {
	return s.name == "Porygon" && s.cfg.Causal && s.cfg.CrossPercent != nil && !s.cfg.PorygonLegacyWire
}

// Each ESC witnesses separate local and cross transaction blocks in Fig. 6.
// Preserve sender partition order and the relative order within each sub-list.
func (s *loadSim) witnessBlocks(w *loadWindow) [][]int {
	var blocks [][]int
	for _, ids := range w.groups {
		if len(ids) == 0 {
			continue
		}
		if s.cfg.CrossPercent == nil || s.name != "Porygon" {
			blocks = append(blocks, ids)
			continue
		}
		var local, cross []int
		for _, id := range ids {
			if s.input.cross(id) {
				cross = append(cross, id)
			} else {
				local = append(local, id)
			}
		}
		if len(local) > 0 {
			blocks = append(blocks, local)
		}
		if len(cross) > 0 {
			blocks = append(blocks, cross)
		}
	}
	return blocks
}

// A local transfer may consume a version produced by an earlier cross-owner
// transfer in the same ESC. Its two writes then belong to the later checkpoint.
// Propagate the dependency through both keys; it clears at the end of this input.
func (s *loadSim) splitPorygonResults(ids []int, local, cross *loadWindow) {
	cross.heldLocal = make(map[int]bool)
	for _, id := range ids {
		tx := s.input.tx[id]
		remote := s.input.cross(id)
		dependent := s.porygonOrderedInput() && (local.retain[tx.from] || local.retain[tx.to])
		if remote || dependent {
			cross.accepted = append(cross.accepted, id)
			local.retain[tx.from], local.retain[tx.to] = true, true
			if !remote {
				cross.heldLocal[id] = true
			}
		} else {
			local.accepted = append(local.accepted, id)
		}
	}
}

// A single admission can produce two checkpoints. Hold its inflight credit
// until both have published. Shared keys stay reserved through the cross root.
func (s *loadSim) executeMixedPorygon(w *loadWindow) {
	local := &loadWindow{id: w.id, inputQC: w.inputQC, inputSlot: w.inputSlot, auth: w.auth, route: "local", writes: map[int]loadAccount{}, retain: map[int]bool{}}
	cross := &loadWindow{id: w.id, inputQC: w.inputQC, inputSlot: w.inputSlot, auth: w.auth, route: "cross", writes: map[int]loadAccount{}}
	s.splitPorygonResults(w.accepted, local, cross)
	parts := boolInt(len(local.accepted) > 0) + boolInt(len(cross.accepted) > 0)
	local.partsLeft, cross.partsLeft = &parts, &parts
	if parts == 2 {
		local.pairedUpdate = cross
	}
	w.writes = map[int]loadAccount{}
	tasks, _ := s.tasks(w)
	height := bits.Len(uint(s.staged.leaves)) - 1
	var reports int
	for _, t := range tasks {
		if len(t.ids) > 0 {
			reports++
		}
	}
	received := threshold(reports, func() {
		now := s.net.now
		readyCross := func() {
			if len(cross.accepted) == 0 {
				return
			}
			cross.exeReady = now
			s.ownerRoutedTx += len(cross.accepted) - len(cross.heldLocal)
			s.heldLocalTx += len(cross.heldLocal)
			s.work(orderPID, "route_kv", s.cost("route_or_split", float64(len(cross.accepted))/calibrationBatch), func() {
				if local.pairedUpdate != nil {
					cross.updateQueued = true
					s.flushMixedRoots()
				} else {
					s.enqueue(&s.uReady, cross)
				}
			})
		}
		if len(local.accepted) == 0 {
			readyCross()
			return
		}
		local.exeReady = now
		s.localRootTx += len(local.accepted)
		s.work(orderPID, "merge_local_roots", s.cost("match_and_merge", math.Max(.05, float64(len(local.accepted))/calibrationBatch)), func() {
			s.candidate(local)
			readyCross()
		})
	})
	s.work(storagePID, "derive_plan", s.cost("derive_plan", math.Max(.1, float64(len(w.accepted))/calibrationBatch)), func() {
		for g, task := range tasks {
			if len(task.ids) == 0 {
				continue
			}
			if len(task.preds) != 0 {
				panic("OC admitted a cross-executor conflict")
			}
			localKeys := map[int]bool{}
			for _, id := range task.ids {
				if !s.input.cross(id) && !cross.heldLocal[id] {
					t := s.input.tx[id]
					localKeys[t.from], localKeys[t.to] = true, true
				}
			}
			leader := g * members
			certificate := threshold(quorum, func() {
				if s.pgFeature("proof") {
					if len(w.pgProofs[g].verifiedBase) != task.opens {
						panic("missing verified execution opening")
					}
					for key, a := range w.pgProofs[g].verifiedBase {
						w.writes[key] = a
					}
				}
				crossBytes := 0
				var updateValues map[int]loadAccount
				if s.porygonStageRecords() {
					updateValues = make(map[int]loadAccount)
				}
				for _, id := range task.ids {
					t := s.input.tx[id]
					records := s.transferBatch(w, []int{id})
					dest := local
					if s.input.cross(id) || cross.heldLocal[id] {
						dest = cross
						if updateValues != nil {
							updateValues[t.from], updateValues[t.to] = w.writes[t.from], w.writes[t.to]
						} else {
							crossBytes += records
						}
					}
					dest.writes[t.from], dest.writes[t.to] = w.writes[t.from], w.writes[t.to]
				}
				var packNS int64
				if len(updateValues) != 0 {
					start := time.Now()
					crossBytes = len(encodeLoadWrites(updateValues))
					packNS = time.Since(start).Nanoseconds()
				}
				// A local result is a certified partition root. A cross result carries
				// updated values for the later U list. One ESC certifies its output tuple.
				localBytes := 0
				if len(localKeys) > 0 {
					localBytes = 32 + fixtureDepth*32
				}
				sigs := quorum * 65
				wire := sigs + localBytes + crossBytes
				kind := "CertifiedWrites"
				if localBytes != 0 {
					local.evidence += sigs + localBytes
					kind = "LocalRoot"
				}
				if crossBytes != 0 {
					kind = "CertifiedWrites"
					if localBytes != 0 {
						kind = "LocalRootAndCrossWrites"
					}
					if s.porygonStageRecords() {
						cross.updateEvidence += sigs + crossBytes
					} else {
						cross.evidence += sigs + crossBytes
					}
				}
				send := func() {
					s.send(kind, leader, orderPID, wire, func() { s.work(orderPID, "verify_esc_result", s.cost("verify_owner_result", 1), received) })
				}
				if packNS > 0 {
					s.work(leader, "encode_esc_update", packNS, send)
				} else {
					send()
				}
			})
			bodyIDs := task.ids
			orderBytes := 32 + orderQuorum*65
			if s.pgFeature("indices") {
				bodyIDs = w.groups[g]
				orderBytes += (len(bodyIDs) + 7) / 8
			}
			for m := range members {
				pid := leader + m
				s.send("OrderedBatch", orderPID, pid, orderBytes, func() {
					var opened map[int]loadAccount
					execute := func() {
						var cost int64
						if s.pgFeature("proof") {
							// Each member executes its verified inputs locally.
							// The opening itself was timed by deliverPGOpening.
							at := time.Now()
							result := loadWindow{writes: maps.Clone(opened)}
							s.transferBatch(&result, task.ids)
							commitment := keccak256(encodeLoadWrites(result.writes))
							ed25519.Sign(s.keys[pid], commitment[:])
							cost = s.measured(at)
						} else {
							cost = s.cost("execute_and_sign", float64(len(task.ids))/calibrationSpan)
						}
						cost += s.cost("owner_execute_update", float64(len(localKeys))/calibrationSpan)
						s.work(pid, "execute_and_sign", cost, func() {
							s.send("Vote", pid, leader, 96, func() { s.work(leader, "verify_vote", s.cost("verify_vote", 1), certificate) })
						})
					}
					// With early witnessing, execution may occur on a new ESC after
					// committee rotation. Retrieve the ordered body even on a cache hit.
					gate := threshold(1+boolInt(s.pgFeature("witness")), execute)
					if s.pgFeature("witness") {
						s.send("GetExecutedBody", pid, storagePID, 32, func() { s.send("ExecutedBody", storagePID, pid, loadBytes(s.input, bodyIDs), gate) })
					}
					if s.pgFeature("proof") {
						s.deliverPGOpening(w.pgProofs[g], pid, pid, "GetOpenings", "Openings", func(values map[int]loadAccount) {
							opened = values
							gate()
						})
						return
					}
					s.send("GetOpenings", pid, storagePID, 4*task.opens, func() {
						s.work(storagePID, "open_snapshot", s.cost("open_snapshot", float64(task.opens)/(2*calibrationSpan)), func() {
							s.send("Openings", storagePID, pid, task.opens*(32*height+48), gate)
						})
					})
				})
			}
		}
	})
}

// One T can incorporate a newer local execution and an earlier cross U that
// now has owner results. Both certify the root after their serial state changes.
func (s *loadSim) terminalCohorts() []*loadWindow {
	first := popLoad(&s.tReady)
	if first == nil {
		return nil
	}
	roots := []*loadWindow{first}
	if s.pgFeature("lists") {
		used := len(first.accepted)
		u := 0
		if first.pairedUpdate != nil {
			u = len(first.pairedUpdate.accepted)
		}
		for len(s.tReady) > 0 {
			next := s.tReady[0]
			extra := 0
			if next.pairedUpdate != nil {
				extra = len(next.pairedUpdate.accepted)
			}
			if used+len(next.accepted) > s.cfg.Batch || u+extra > s.cfg.Batch {
				break
			}
			roots = append(roots, popLoad(&s.tReady))
			used += len(next.accepted)
			u += extra
		}
		return roots
	}
	if s.cfg.CrossPercent != nil && s.name == "Porygon" && len(s.tReady) > 0 && first.route != s.tReady[0].route {
		roots = append(roots, popLoad(&s.tReady))
	}
	return roots
}

// T for local and U for cross from the same input tuple share one OC proposal.
func (s *loadSim) flushMixedRoots() {
	for s.nextReadyRoot < len(s.rootJobs) {
		w := s.rootJobs[s.nextReadyRoot]
		if !w.rootReceived || (w.pairedUpdate != nil && !w.pairedUpdate.updateQueued) {
			break
		}
		s.tReady = append(s.tReady, w)
		s.nextReadyRoot++
	}
	s.trySlot()
}

type loadMixedCheckpoint struct {
	InputSlot, UpdateSlot, FinalSlot          int
	ID                                        int
	Route                                     string
	InputQC, Execution, UpdateQC, OwnersReady int64
}

type loadMixedResult struct {
	UpdateListEvidenceBytes, RootEvidenceBytes     int `json:",omitempty"`
	HeldLocal                                      int `json:",omitempty"`
	AccountsChecked, Local, Cross, SelfTransfers   int
	LocalRootTx, OwnerRoutedTx, FollowerDispatches int
	SourceRows, RootByTx                           []int
	StateRoots                                     []string
	CrossByTx                                      []bool
	Checkpoints                                    []loadMixedCheckpoint
}

func (s *loadSim) auditMixed(ref []loadAccount) (*loadMixedResult, error) {
	m := &loadMixedResult{HeldLocal: s.heldLocalTx, AccountsChecked: len(ref), LocalRootTx: s.localRootTx, OwnerRoutedTx: s.ownerRoutedTx, FollowerDispatches: s.followerDispatches}
	for i, a := range ref {
		b := s.committed.accounts[i]
		if a.nonce != b.nonce || a.balance.Cmp(b.balance) != 0 {
			return nil, fmt.Errorf("final account mismatch %d", i)
		}
	}
	for id, tx := range s.input.tx {
		x := s.input.cross(id)
		if x {
			m.Cross++
		} else {
			m.Local++
		}
		if tx.from == tx.to {
			m.SelfTransfers++
		}
		if s.cfg.Record {
			m.CrossByTx = append(m.CrossByTx, x)
		}
	}
	if s.cfg.Record {
		m.SourceRows = s.input.sourceRows
		m.RootByTx = make([]int, len(s.input.tx))
		for i := range m.RootByTx {
			m.RootByTx[i] = -1
		}
	}
	var committedLocal, committedCross int
	for idx, w := range s.rootJobs {
		if s.porygonStageRecords() {
			m.UpdateListEvidenceBytes += w.updateEvidence
			m.RootEvidenceBytes += w.evidence
		}
		if w.pairedUpdate != nil && (w.finalSlot != w.pairedUpdate.updateSlot || w.leaderQCAt != w.pairedUpdate.updateQC) {
			return nil, fmt.Errorf("mixed L batch %d did not pair local T with cross U", w.id)
		}
		for _, id := range w.accepted {
			if s.cfg.Record {
				m.RootByTx[id] = idx
			}
			if s.input.cross(id) {
				committedCross++
			} else {
				committedLocal++
			}
			if s.name == "Porygon" && ((s.input.cross(id) || w.heldLocal[id]) != (w.route == "cross") || w.exeReady < w.inputQC || w.broadcastAt < w.exeReady || (w.route == "cross" && (w.updateQC < w.exeReady || w.ownersReady < w.updateQC || w.broadcastAt < w.ownersReady)) || (w.route == "local" && (w.updateQC != 0 || w.ownersReady != 0))) {
				return nil, fmt.Errorf("incorrect Porygon endpoint for tx %d", id)
			}
		}
		if s.cfg.Record {
			m.StateRoots = append(m.StateRoots, hex.EncodeToString(w.root[:]))
			m.Checkpoints = append(m.Checkpoints, loadMixedCheckpoint{w.inputSlot, w.updateSlot, w.finalSlot, w.id, w.route, w.inputQC, w.exeReady, w.updateQC, w.ownersReady})
		}
	}
	if s.name == "Porygon" && (m.LocalRootTx+m.HeldLocal != committedLocal || m.OwnerRoutedTx != committedCross) {
		return nil, fmt.Errorf("lost Porygon route")
	}
	expectedFollowerJobs := len(s.input.tx)
	if s.nativeFolium != nil {
		for _, t := range s.input.tx {
			if foliumOwner(s.input, t.from, s.nativeFolium.Followers) != foliumOwner(s.input, t.to, s.nativeFolium.Followers) {
				expectedFollowerJobs++
			}
		}
	}
	if s.name == "Folium" && m.FollowerDispatches != expectedFollowerJobs {
		return nil, fmt.Errorf("incorrect local/cross follower execution count")
	}
	return m, nil
}
