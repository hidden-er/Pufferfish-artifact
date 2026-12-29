package main

import (
	"fmt"
	"math"
	"math/bits"
	"slices"
	"time"
)

func stateAt(base []loadAccount, writes map[int]loadAccount, key int) loadAccount {
	if a, ok := writes[key]; ok {
		return a
	}
	return base[key]
}
func (s *loadSim) transferBatch(w *loadWindow, ids []int) int {
	records := 0
	for _, id := range ids {
		tx := s.input.tx[id]
		before := stateAt(s.committed.accounts, w.writes, tx.from)
		s.checkNonce(id, before)
		a := loadDebit(before, tx.amount)
		w.writes[tx.from] = a
		b := loadCredit(stateAt(s.committed.accounts, w.writes, tx.to), tx.amount)
		w.writes[tx.to] = b
		if s.name == "ours" {
			records += 2 * versionBytes
		} else {
			records += 28 + len(a.balance.Bytes()) + len(b.balance.Bytes())
		}
	}
	return records
}
func (s *loadSim) folium(w *loadWindow) {
	w.accepted = w.ids
	w.writes = map[int]loadAccount{}
	sample := &s.nativeFolium.Blocks[w.id]
	first := w.id * s.cfg.Batch
	if len(w.ids) != min(s.cfg.Batch, len(s.input.tx)-first) {
		panic("Folium trace batch size mismatch")
	}
	groups := make([][]int, s.nativeFolium.Followers)
	for i, id := range w.ids {
		if id != first+i {
			panic("Folium trace admission order mismatch")
		}
		t := s.input.tx[id]
		a, b := foliumOwner(s.input, t.from, len(groups)), foliumOwner(s.input, t.to, len(groups))
		groups[a] = append(groups[a], id)
		if a != b {
			groups[b] = append(groups[b], id)
		}
	}
	active := 0
	for _, ids := range groups {
		if len(ids) > 0 {
			active++
		}
	}
	all := threshold(active, func() {
		s.work(orderPID, "match_and_merge", sample.MatchNS, func() {
			w.matched = s.net.now
			s.foliumReady[w.id] = w
			for {
				f := s.foliumReady[s.nextFolium]
				if f == nil {
					break
				}
				delete(s.foliumReady, s.nextFolium)
				s.nextFolium++
				s.candidate(f)
			}
		})
	})
	s.work(orderPID, "route_and_encode", sample.RouteNS, func() {
		for g, ids := range groups {
			if len(ids) == 0 {
				continue
			}
			lane := sample.Lanes[g]
			if lane.Actions != len(ids) {
				panic("Folium trace owner mismatch")
			}
			pid := g * members
			s.send("Subtransactions", orderPID, pid, lane.Request, func() {
				s.work(pid, "mpt_update_proof_and_sign", lane.ServiceNS, func() {
					s.followerDispatches += len(ids)
					for _, id := range ids {
						t := s.input.tx[id]
						if foliumOwner(s.input, t.from, len(groups)) == g {
							s.checkNonce(id, s.followers[t.from])
							v := loadDebit(s.followers[t.from], t.amount)
							s.followers[t.from] = v
							w.writes[t.from] = v
						}
						if foliumOwner(s.input, t.to, len(groups)) == g {
							v := loadCredit(s.followers[t.to], t.amount)
							s.followers[t.to] = v
							w.writes[t.to] = v
						}
					}
					sendReceipt := func() {
						s.send("OwnerResult", pid, orderPID, lane.Reply, func() {
							w.allAnswers = max(w.allAnswers, s.net.now)
							w.evidence += lane.Reply
							s.work(orderPID, "verify_receipts_and_mpt", lane.VerifyNS, all)
						})
					}
					if s.cfg.PauseFollowerNS > 0 && g == s.cfg.PauseFollowerGroup && w.id == s.cfg.PauseWindow {
						w.replyReady = s.net.now
						s.net.at(s.net.now+s.cfg.PauseFollowerNS, func() { w.replyReleased = s.net.now; sendReceipt() })
					} else {
						sendReceipt()
					}
				})
			})
		}
	})
}

type loadTask struct {
	lane        int
	exports     map[int][]int
	boundary    taskPlan
	initialFrom map[int]int

	ids                           []int
	preds, succ                   []int
	opens, bytes, nodes, material int
	openingKeys                   map[int]bool
	openingBytes, proofParents    int
	computed                      bool
	ready                         [members]int
}

func (s *loadSim) tasks(w *loadWindow) ([committees]loadTask, int) {
	var ts [committees]loadTask
	ids := w.accepted
	if s.name == "ours" && s.cfg.Grouping == "components" {
		started := time.Now()
		chosen, depth, edges, changed := componentSchedule(s.input, ids)
		w.groupingNS = time.Since(started).Nanoseconds()
		ids = chosen
		s.depthSum += depth
		s.edgeSum += edges
		if changed {
			s.regrouped++
		}
	}
	for i, id := range ids {
		g := s.input.owners[s.input.tx[id].from]
		if s.name == "ours" {
			g = i * committees / len(w.accepted)
		}
		ts[g].ids = append(ts[g].ids, id)
	}
	last := map[int]int{}
	var graph dependencies
	var shadow window
	// Placement needs the common tree geometry and the final writing task for each key.
	shadow.initial = &snapshot{credits: tree{values: s.geometry}}
	for g := range ts {
		seen := [committees]bool{}
		for _, id := range ts[g].ids {
			tx := s.input.tx[id]
			for _, key := range [2]int{tx.from, tx.to} {
				prev, ok := last[key]
				if s.name == "ours" && ok && prev != g {
					if ts[prev].exports == nil {
						ts[prev].exports = map[int][]int{}
					}
					ts[prev].exports[g] = append(ts[prev].exports[g], key)
				}
				ref := snapshotRef
				if !ok {
					ts[g].opens++
				} else {
					ref = writeRef{prev, 0}
					if prev != g {
						seen[prev] = true
					}
				}
				shadow.tasks[g] = append(shadow.tasks[g], transfer{recipient: key})
				graph.inputs[g] = append(graph.inputs[g], inputRefs{ref, writeRef{g, 0}})
				last[key] = g
			}
		}
		for pred, yes := range seen {
			if yes {
				ts[g].preds = append(ts[g].preds, pred)
				ts[pred].succ = append(ts[pred].succ, g)
			}
		}
		graph.pred[g] = ts[g].preds
	}
	total := 0
	if s.name == "ours" {
		cfg := deployment{LinkBPS: s.cfg.LinkBPS, StorageBPS: s.cfg.StorageBPS, PropagationNS: s.cfg.PropagationNS}
		plan := s.planner.planWithScore(&shadow, s.costs, true, dependencyScore(&graph, &shadow, s.costs, cfg))
		for g, p := range plan.tasks {
			ts[g].nodes = len(p.nodes)
			ts[g].boundary = p
			ts[g].material = materialSize(&p, 0) + s.costs.indexExtraBytes*(len(p.roots)+len(p.nodes))
			total += ts[g].material
		}
	}
	return ts, total
}
func (s *loadSim) ownerSets(w *loadWindow) [committees]map[int]bool {
	var sets [committees]map[int]bool
	for _, id := range w.accepted {
		t := s.input.tx[id]
		for _, key := range [2]int{t.from, t.to} {
			g := s.input.owners[key]
			if sets[g] == nil {
				sets[g] = map[int]bool{}
			}
			sets[g][key] = true
		}
	}
	return sets
}

// Include one sibling for each untouched branch of an actual batched opening.
func proofSize(keys map[int]bool, leaves int) int {
	nodes := make([]int, 0, len(keys))
	for k := range keys {
		nodes = append(nodes, leaves+k)
	}
	slices.Sort(nodes)
	siblings := 0
	for len(nodes) > 0 && nodes[0] > 1 {
		n := 0
		for j := 0; j < len(nodes); {
			p := nodes[j]
			j++
			if j < len(nodes) && p%2 == 0 && nodes[j] == p+1 {
				j++
			} else {
				siblings++
			}
			nodes[n] = p / 2
			n++
		}
		nodes = nodes[:n]
	}
	return 48*len(keys) + 32*siblings
}
func (s *loadSim) execute(w *loadWindow) {
	w.writes = map[int]loadAccount{}
	ts, material := s.tasks(w)
	w.material = material
	active := 0
	for _, t := range ts {
		if len(t.ids) > 0 {
			active++
		}
	}
	scale := float64(len(w.accepted)) / calibrationBatch
	prepared := threshold(1+boolInt(s.name == "Porygon"), func() {
		if s.name == "Porygon" {
			s.work(orderPID, "route_kv", s.cost("route_or_split", scale), func() { s.enqueue(&s.uReady, w) })
		} else {
			s.work(storagePID, "verify_install", s.cost("verify_and_install", scale)+int64(s.costs.storeMaterialNS(material)), func() { s.candidate(w) })
		}
	})
	received := threshold(active, prepared)
	var gate func(int, int)
	var cert [committees]func()
	height := bits.Len(uint(s.staged.leaves)) - 1
	for g := range ts {
		t := &ts[g]
		if len(t.ids) == 0 {
			continue
		}
		cert[g] = threshold(quorum, func() {
			if t.computed {
				panic("duplicate task result")
			}
			t.computed = true
			t.bytes = s.transferBatch(w, t.ids) + quorum*65 + t.material
			origin := g * members
			dest := storagePID
			if s.name == "Porygon" {
				dest = orderPID
			}
			s.send("CertifiedWrites", origin, dest, t.bytes, func() { w.evidence += t.bytes; received() })
			for _, succ := range t.succ {
				deliveryBytes := t.bytes - t.material
				if s.name == "ours" {
					deliveryBytes = quorum*65 + 32*(1+len(t.succ)) + versionBytes*len(t.exports[succ])
				}
				for m := range members {
					pid := succ*members + m
					s.send("PredecessorResult", origin, pid, deliveryBytes, func() {
						s.work(pid, "verify_predecessor", s.cost("verify_vote", float64(quorum))+int64(float64(deliveryBytes)*s.costs.DigestNSPerByte), func() { gate(succ, m) })
					})
				}
			}
		})
	}
	gate = func(g, m int) {
		t := &ts[g]
		t.ready[m]++
		if t.ready[m] != len(t.preds)+1 {
			return
		}
		pid := g*members + m
		// This path replays the complete measured service, including openings.
		ns := s.cost("execute_and_sign", float64(len(t.ids))/calibrationSpan)
		ns += int64(float64(t.nodes)*s.costs.ParentNS + float64(t.material)*(s.costs.DigestNSPerByte+s.costs.WorkerOtherNSPerByte))
		s.work(pid, "execute_and_sign", ns, func() {
			s.send("Vote", pid, g*members, 96, func() { s.work(g*members, "verify_vote", s.cost("verify_vote", 1), cert[g]) })
		})
	}
	s.work(storagePID, "derive_plan", s.cost("derive_plan", math.Max(.1, scale))+w.groupingNS, func() {
		if s.name == "Porygon" {
			sets := s.ownerSets(w)
			groups := 0
			for _, keys := range sets {
				if len(keys) > 0 {
					groups++
				}
			}
			all := threshold(groups, prepared)
			for g, keys := range sets {
				if len(keys) == 0 {
					continue
				}
				size := proofSize(keys, s.staged.leaves)
				qu := threshold(quorum, all)
				for m := range members {
					pid := g*members + m
					s.send("GetOwnerProof", pid, storagePID, 4*len(keys), func() {
						s.work(storagePID, "open_owner_proof", s.cost("open_owner_proof", float64(len(keys))/calibrationSpan), func() {
							s.send("OwnerProof", storagePID, pid, size, func() {
								s.work(pid, "verify_owner_proof", s.cost("verify_owner_proof", float64(len(keys))/calibrationSpan), qu)
							})
						})
					})
				}
			}
		}
		for g, t := range ts {
			if len(t.ids) == 0 {
				continue
			}

			for m := range members {
				pid := g*members + m
				s.send("OrderedBatch", orderPID, pid, 32+orderQuorum*65, func() {
					s.send("GetOpenings", pid, storagePID, 4*t.opens, func() {
						s.work(storagePID, "open_snapshot", s.cost("open_snapshot", float64(t.opens)/(2*calibrationSpan)), func() {
							s.send("Openings", storagePID, pid, t.opens*(32*height+48), func() { gate(g, m) })
						})
					})
				})
			}
		}
	})
}
func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
func (s *loadSim) ownerUpdate(w *loadWindow) {
	sets := s.ownerSets(w)
	groups := 0
	for _, v := range sets {
		if len(v) > 0 {
			groups++
		}
	}
	all := threshold(groups, func() {
		s.work(orderPID, "merge_owner_roots", s.cost("match_and_merge", 1), func() { w.ownersReady = s.net.now; s.candidate(w) })
	})
	for g, keys := range sets {
		if len(keys) == 0 {
			continue
		}
		q := threshold(quorum, all)
		openingBytes := 0
		if s.cfg.CrossPercent != nil {
			openingBytes = proofSize(keys, s.staged.leaves)
		}
		size := 0
		for k := range keys {
			a, ok := w.writes[k]
			if !ok {
				panic(fmt.Sprintf("missing write %d", k))
			}
			size += 14 + len(a.balance.Bytes())
		}
		var proof *pgOpening
		if s.pgFeature("proof") {
			proof = pinPGOpening(s.committed, keys)
		}
		w.evidence += quorum*65 + 64 + fixtureDepth*32
		for m := range members {
			pid := g*members + m
			apply := func() {
				s.work(pid, "owner_execute_update", s.cost("owner_execute_update", float64(len(keys))/calibrationSpan), func() {
					s.send("OwnerResult", pid, orderPID, 64+64+fixtureDepth*32, func() { s.work(orderPID, "verify_owner_result", s.cost("verify_owner_result", 1), q) })
				})
			}
			if proof != nil {
				// Both destinations are known from the confirmed U. The owner must
				// receive the signed updates AND the proof before applying writes.
				gate := threshold(2, apply)
				s.send("DistributeKV", orderPID, pid, size, gate)
				s.deliverPGOpening(proof, orderPID, pid, "GetOwnerProof", "OwnerProof", func(_ map[int]loadAccount) { gate() })
				continue
			}
			s.send("DistributeKV", orderPID, pid, size, func() {
				if s.cfg.CrossPercent == nil {
					apply()
					return
				}
				s.send("GetOwnerProof", pid, storagePID, 4*len(keys), func() {
					s.work(storagePID, "open_owner_proof", s.cost("open_owner_proof", float64(len(keys))/calibrationSpan), func() {
						s.send("OwnerProof", storagePID, pid, openingBytes, func() {
							s.work(pid, "verify_owner_proof", s.cost("verify_owner_proof", float64(len(keys))/calibrationSpan), apply)
						})
					})
				})
			})
		}
	}
}
