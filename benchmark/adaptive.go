package main

import (
	"cmp"
	"math/bits"
	"slices"
	"sort"
)

const placementTrials = 32

type placementCosts struct {
	indexExtraBytes                           int // extra position bytes in the stream ledger above height 15
	LeafNS, ParentNS, DigestNSPerByte         float64
	WorkerOtherNSPerByte, StoreOtherNSPerByte float64
}

type subtreeCandidate struct {
	root, task, leaves, parents int
}

func (c subtreeCandidate) bytes(costs *placementCosts) int {
	return rootBytes + costs.indexExtraBytes + (nodeBytes+costs.indexExtraBytes)*(c.leaves+c.parents)
}

type placementWork struct {
	workerNS                        [committees]float64
	materialByTask                  [committees]int
	bytes, leaves, parents, anchors int
}

func (c *placementCosts) score(w placementWork) float64 {
	var worker float64
	for _, cost := range w.workerNS {
		worker = max(worker, cost)
	}
	// Terms common to the three placements cancel, including base execution.
	return worker + c.storeMaterialNS(w.bytes) + float64(w.anchors)*c.ParentNS -
		c.treeNS(w.leaves, w.parents)
}

func (c *placementCosts) treeNS(leaves, parents int) float64 {
	return float64(leaves)*c.LeafNS + float64(parents)*c.ParentNS
}

func (c *placementCosts) storeMaterialNS(bytes int) float64 {
	return float64(bytes) * (c.DigestNSPerByte + c.StoreOtherNSPerByte)
}

func (w placementWork) with(candidate subtreeCandidate, proof []bool, costs *placementCosts) placementWork {
	for pos := candidate.root / 2; pos > 0 && !proof[pos]; pos /= 2 {
		w.anchors++
	}
	w.add(candidate, costs)
	return w
}

func (w *placementWork) add(candidate subtreeCandidate, costs *placementCosts) {
	addedBytes := candidate.bytes(costs)
	w.materialByTask[candidate.task] += addedBytes
	w.bytes += addedBytes
	w.leaves += candidate.leaves
	w.parents += candidate.parents
	w.workerNS[candidate.task] += costs.treeNS(candidate.leaves, candidate.parents) +
		float64(addedBytes)*(costs.DigestNSPerByte+costs.WorkerOtherNSPerByte)
}

func addBoundary(p *plan, root int) {
	p.cut[root] = true
	markProof(p.proof, root)
}

func markProof(proof []bool, root int) {
	for pos := root / 2; pos > 0 && !proof[pos]; pos /= 2 {
		proof[pos] = true
	}
}

type rankedSubtree struct {
	subtreeCandidate
	saving float64
}

// subtreeCounts fits the supported tree height (see maxHeight in tree.go).
type subtreeCounts struct{ leaves, parents uint16 }

type adaptivePlanner struct {
	owners      []uint32
	counts      []subtreeCounts
	prefixProof []bool
	output      plan
}

// The returned slices belong to the window workspace and are reused by its
// next plan. Each run consumes its plan before the workspace is used again.
func (s *adaptivePlanner) plan(w *window, costs *placementCosts, tryPrefixes bool) plan {
	return s.planWithScore(w, costs, tryPrefixes, costs.score)
}

func (s *adaptivePlanner) planWithScore(w *window, costs *placementCosts, tryPrefixes bool, scorePlan func(placementWork) float64) plan {
	leaves := len(w.initial.credits.values)
	if len(s.owners) != 2*leaves {
		s.owners = make([]uint32, 2*leaves)
		s.counts = make([]subtreeCounts, 2*leaves)
		s.prefixProof = make([]bool, 2*leaves)
		s.output = plan{cut: make([]bool, 2*leaves), proof: make([]bool, 2*leaves)}
	}
	owners, counts := s.owners, s.counts
	clear(owners[leaves:])
	markOwnerLeaves(w, owners[leaves:])
	for pos := leaves; pos < len(owners); pos++ {
		counts[pos].leaves = 0
		if owners[pos] != 0 {
			counts[pos].leaves = 1
		}
	}
	for pos := leaves - 1; pos > 0; pos-- {
		left, right := 2*pos, 2*pos+1
		owners[pos] = owners[left] | owners[right]
		counts[pos] = subtreeCounts{}
		if owners[pos] != 0 {
			counts[pos].leaves = counts[left].leaves + counts[right].leaves
			counts[pos].parents = counts[left].parents + counts[right].parents + 1
		}
	}

	var best [placementTrials]rankedSubtree
	ranked := best[:0]
	var fullWork placementWork
	// Ascending positions also give the deterministic tie-break for the ranking.
	for pos := 1; pos < len(owners); pos++ {
		owner := owners[pos]
		if owner == 0 {
			continue
		}
		if owner&(owner-1) != 0 {
			fullWork.anchors++
			continue
		}
		if owner == owners[pos/2] {
			continue
		}
		candidate := subtreeCandidate{pos, bits.TrailingZeros32(owner), int(counts[pos].leaves), int(counts[pos].parents)}
		fullWork.add(candidate, costs)
		saving := costs.treeNS(candidate.leaves, candidate.parents) - costs.storeMaterialNS(candidate.bytes(costs))
		if saving <= 0 || len(ranked) == len(best) && saving <= ranked[len(ranked)-1].saving {
			continue
		}
		position := sort.Search(len(ranked), func(i int) bool { return saving > ranked[i].saving })
		if len(ranked) < len(best) {
			ranked = ranked[:len(ranked)+1]
		}
		copy(ranked[position+1:], ranked[position:])
		ranked[position] = rankedSubtree{candidate, saving}
	}
	if len(ranked) == 0 {
		return plan{}
	}
	p := &s.output
	clear(p.cut)
	clear(p.proof)
	var chosen placementWork
	chosenScore := 0.0
	for _, candidate := range ranked {
		trial := chosen.with(candidate.subtreeCandidate, p.proof, costs)
		if score := scorePlan(trial); score < chosenScore {
			chosen, chosenScore = trial, score
			addBoundary(p, candidate.root)
		}
	}
	if tryPrefixes {
		var prefixWork placementWork
		proof := s.prefixProof
		clear(proof)
		bestPrefix := 0
		for i, candidate := range ranked {
			prefixWork = prefixWork.with(candidate.subtreeCandidate, proof, costs)
			markProof(proof, candidate.root)
			if score := scorePlan(prefixWork); score < chosenScore {
				chosenScore, bestPrefix = score, i+1
			}
		}
		if bestPrefix > 0 {
			clear(p.cut)
			clear(p.proof)
			for _, candidate := range ranked[:bestPrefix] {
				addBoundary(p, candidate.root)
			}
		}
	}
	if scorePlan(fullWork) < chosenScore {
		clear(p.cut)
		clear(p.proof)
		for pos, owner := range owners {
			if owner != 0 && owner&(owner-1) == 0 && owners[pos/2] != owner {
				addBoundary(p, pos)
			}
		}
	} else if chosenScore == 0 {
		return plan{}
	}
	for task := range p.tasks {
		p.tasks[task].roots = p.tasks[task].roots[:0]
		p.tasks[task].nodes = p.tasks[task].nodes[:0]
	}
	for pos := 1; pos < len(owners); pos++ {
		owner := owners[pos]
		if owner == 0 || (!p.cut[pos] && owners[pos/2] == 0) {
			owners[pos] = 0
			continue
		}
		task := &p.tasks[bits.TrailingZeros32(owner)]
		task.nodes = append(task.nodes, pos)
		if p.cut[pos] {
			task.roots = append(task.roots, pos)
		}
	}
	return *p
}

// Stream placement uses task IDs, since a physical committee can own several
// independently certified tasks. Zero means untouched, -1 means mixed.
type streamTree struct {
	owner, leaves, parents int
}

func joinWriters(a, b streamTree) streamTree {
	owner := a.owner
	if owner == 0 {
		owner = b.owner
	} else if b.owner != 0 && b.owner != owner {
		owner = -1
	}
	return streamTree{owner, a.leaves + b.leaves, 1 + a.parents + b.parents}
}

// Visit one level at a time, so both children have final counts before
// their parent is read. A missing sibling from an older generation must
// also be invisible to walkSubtree, which reads the tree directly.
func (a *planningWorkspace) frontier(n int) [][]subtreeCandidate {
	a.choices = scratchSlice(a.choices, n)
	for i := range a.choices {
		a.choices[i] = a.choices[i][:0]
	}
	for i := 0; i < len(a.touched); i++ {
		p := a.touched[i] / 2
		if p == 0 || a.marked[p] == a.epoch {
			continue
		}
		a.marked[p] = a.epoch
		left := 2 * p
		if a.marked[left] != a.epoch {
			a.tree[left] = streamTree{}
		}
		if a.marked[left+1] != a.epoch {
			a.tree[left+1] = streamTree{}
		}
		a.tree[p] = joinWriters(a.tree[left], a.tree[left+1])
		a.touched = append(a.touched, p)
	}
	for _, pos := range a.touched {
		v := a.tree[pos]
		if v.owner > 0 && a.tree[pos/2].owner != v.owner {
			g := v.owner - 1
			a.choices[g] = append(a.choices[g], subtreeCandidate{pos, g, v.leaves, v.parents})
		}
	}
	return a.choices
}

func frontierChoices(tree []streamTree, n int) [][]subtreeCandidate {
	leaves := len(tree) / 2
	for p := leaves - 1; p > 0; p-- {
		a, b := tree[2*p], tree[2*p+1]
		if a.owner == 0 && b.owner == 0 {
			continue
		}
		tree[p] = joinWriters(a, b)
	}
	byTask := make([][]subtreeCandidate, n)
	for pos, v := range tree {
		if v.owner > 0 && tree[pos/2].owner != v.owner {
			g := v.owner - 1
			byTask[g] = append(byTask[g], subtreeCandidate{pos, g, v.leaves, v.parents})
		}
	}
	return byTask
}

type boundaryLoad struct{ leaves, parents, roots, extraLeaves, extraParents int }

const streamNodeBytes = 36
const streamRootBytes = 68

func wireNS(bytes int, bps int64) float64 { return float64(bytes) * 8e9 / float64(bps) }

// A binary multiproof with L opened leaves and I internal joins has
// I+1-L sibling hashes. An empty opening has no proof.
func openingSize(opened, joins int) int {
	if opened == 0 {
		return 0
	}
	return 48*opened + 32*(joins+1-opened)
}

// Count the newly covered joins once per task, also when trying larger cuts.
func extendOpening(seen []int, task, pos int) int {
	added := 0
	for p := pos / 2; p > 0 && seen[p] != task+1; p /= 2 {
		seen[p] = task + 1
		added++
	}
	return added
}

type versionCost struct {
	delays                               []float64
	incomingHashBytes, outgoingHashBytes int
}

// makeReport hashes every outgoing projection and the commitment vector once.
// Each receiver checks its own opening and the entire vector. Both costs are
// invariant across cuts. Only the designated sender serializes the openings.
func (s *loadSim) versionCosts(tasks []loadTask) []versionCost {
	edges := make([]versionCost, len(tasks))
	for i, t := range tasks {
		vector := 32 * (1 + len(t.succ))
		edges[i].outgoingHashBytes = vector
		bytes := 0
		for _, g := range t.succ {
			projection := versionBytes * len(t.exports[g])
			edges[i].outgoingHashBytes += projection
			edges[g].incomingHashBytes += vector + projection
			bytes += vector + projection + 32 + 65
			edges[g].delays = append(edges[g].delays, float64(s.cfg.PropagationNS)+wireNS(members*bytes, s.cfg.LinkBPS))
		}
	}
	return edges // ascending sender IDs, as in each task's sorted preds
}

// Both clocks deliver the report through the ordering quorum. Only storage
// receives the nodes. The caller supplies the start of each transfer.
type treeArrivals struct{ order, storage float64 }

func (a *treeArrivals) deliver(start float64, report, nodes int, linkBPS, storageBPS int64) {
	a.order = max(a.order, start+wireNS(orderQuorum*report, linkBPS))
	a.storage = max(a.storage, start+wireNS(report+nodes, storageBPS))
}

func (a treeArrivals) completion(orderWork, storeWork float64) float64 {
	return max(a.order+orderWork, a.storage+storeWork)
}

// Prefix trials progress in task order. Once a task's winning cut is
// fixed, its arrival and lane state are invariant for all later trials.
type schedulePrefix struct {
	lanes                [committees]float64
	arrival              treeArrivals
	storeWork, orderWork float64
	total                streamTree
}

func (s *loadSim) prefixEvaluator(tasks []loadTask, total streamTree) func(int, []boundaryLoad) float64 {
	c := s.costs
	prop := float64(s.cfg.PropagationNS)
	edges := s.versionCosts(tasks)
	finish := make([]float64, len(tasks))
	type taskPrice struct {
		header          int
		verify, opening float64
	}
	base := make([]taskPrice, len(tasks))
	for g, t := range tasks {
		base[g] = taskPrice{140 + 32*len(t.preds) + (4+2*versionBytes)*len(t.ids),
			float64(len(t.preds)*quorum) * s.service["verify_vote"][s.cfg.Cost],
			prop + wireNS(openingSize(t.opens, t.proofParents), s.cfg.StorageBPS)}
	}
	step := func(state *schedulePrefix, g int, x boundaryLoad) {
		t := &tasks[g]
		opening := base[g].opening
		if x.extraLeaves != 0 || x.extraParents != 0 {
			opening = prop + wireNS(openingSize(t.opens+x.extraLeaves, t.proofParents+x.extraParents), s.cfg.StorageBPS)
		}
		ready := max(state.lanes[t.lane], opening)
		for j, p := range t.preds {
			ready = max(ready, finish[p]+edges[g].delays[j])
		}
		nodes := streamNodeBytes * (x.leaves + x.parents)
		header := base[g].header + streamRootBytes*x.roots
		reportHashes := header + edges[g].outgoingHashBytes
		worker := base[g].verify + c.treeNS(t.opens+x.leaves+x.extraLeaves, t.proofParents+x.parents+x.extraParents)
		worker += float64(reportHashes+edges[g].incomingHashBytes+nodes)*c.DigestNSPerByte + float64(nodes+streamRootBytes*x.roots)*c.WorkerOtherNSPerByte
		state.lanes[t.lane] = ready + worker
		finish[g] = state.lanes[t.lane]
		state.arrival.deliver(finish[g]+2*prop, header+quorum*65, nodes, s.cfg.LinkBPS, s.cfg.StorageBPS)
		state.storeWork += c.storeMaterialNS(nodes) + float64(reportHashes)*c.DigestNSPerByte
		state.orderWork += float64(reportHashes+4+32+32) * c.DigestNSPerByte
		state.total.leaves -= x.leaves
		state.total.parents -= x.parents
	}
	fixed := schedulePrefix{total: total}
	first := 0
	return func(g int, cuts []boundaryLoad) float64 {
		// Reapply the selected prefix, which need not be the last trial.
		for ; first < g; first++ {
			step(&fixed, first, cuts[first])
		}
		trial := fixed
		for i := g; i < len(tasks); i++ {
			step(&trial, i, cuts[i])
		}
		merge := c.treeNS(trial.total.leaves, trial.total.parents)
		return trial.arrival.completion(trial.orderWork+merge+c.treeNS(0, trial.total.parents), trial.storeWork+merge)
	}
}

// Visit just the changed nodes of a single-writer subtree. The frontiers
// are disjoint, so no task needs to scan another task's written keys.
func walkSubtree(tree []streamTree, pos int, visit func(int)) {
	if tree[pos].owner == 0 {
		return
	}
	visit(pos)
	if pos < len(tree)/2 {
		walkSubtree(tree, 2*pos, visit)
		walkSubtree(tree, 2*pos+1, visit)
	}
}

// Algorithm 1. The empty prefix keeps the current score. A strict improvement
// retains the shorter prefix on ties. Extra input paths are optional for a
// fixture with already authenticated values.
func selectTaskPrefixes(byTask [][]subtreeCandidate, c *placementCosts, rootSize, nodeSize int,
	extend func(int, subtreeCandidate, *boundaryLoad), evaluate func([]boundaryLoad) float64) ([]boundaryLoad, float64) {
	var scratch planningWorkspace
	return scratch.selectPrefixes(byTask, c, rootSize, nodeSize, extend, func(_ int, loads []boundaryLoad) float64 { return evaluate(loads) })
}

func (w *planningWorkspace) selectPrefixes(byTask [][]subtreeCandidate, c *placementCosts, rootSize, nodeSize int,
	extend func(int, subtreeCandidate, *boundaryLoad), evaluate func(int, []boundaryLoad) float64) ([]boundaryLoad, float64) {
	loads := make([]boundaryLoad, len(byTask))
	score := evaluate(0, loads)
	for g, choices := range byTask {
		w.ranked = scratchSlice(w.ranked, len(choices))
		for i, a := range choices {
			gain := c.treeNS(a.leaves, a.parents) - c.storeMaterialNS(rootSize+nodeSize*(a.leaves+a.parents))
			w.ranked[i] = rankedSubtree{a, gain}
		}
		slices.SortFunc(w.ranked, func(a, b rankedSubtree) int {
			if diff := cmp.Compare(b.saving, a.saving); diff != 0 {
				return diff
			}
			return a.root - b.root
		})
		for i, v := range w.ranked {
			choices[i] = v.subtreeCandidate
		}
		var trial, best boundaryLoad
		for i, a := range choices {
			trial.leaves += a.leaves
			trial.parents += a.parents
			trial.roots++
			if extend != nil {
				extend(g, a, &trial)
			}
			n := i + 1
			if n > placementTrials && n&(n-1) != 0 && n != len(choices) {
				continue
			}
			loads[g] = trial
			if value := evaluate(g, loads); value < score {
				best, score = trial, value
			}
		}
		loads[g] = best
	}
	return loads, score
}
func (a *planningWorkspace) countOpenings(tasks []loadTask) {
	seen := a.seen
	leaves := len(seen)
	for g := range tasks {
		t := &tasks[g]
		t.opens = len(t.openingKeys)
		for k := range t.openingKeys {
			t.proofParents += extendOpening(seen, a.openingEpoch-2*len(tasks)+g, leaves+k)
		}
	}
}

func (s *loadSim) placeBoundaries(tasks []loadTask, work *planningWorkspace, stats *planStats) {
	tree, seen := work.tree, work.seen
	leaves := len(tree) / 2
	byTask := work.frontier(len(tasks))
	work.countOpenings(tasks)
	offset := work.openingEpoch - len(tasks)
	extend := func(g int, a subtreeCandidate, trial *boundaryLoad) {
		t := &tasks[g]
		if len(t.initialFrom) == 0 {
			return
		}
		if trial.roots == 1 {
			for k := range t.openingKeys {
				extendOpening(seen, offset+g, leaves+k)
			}
		}
		walkSubtree(tree, a.root, func(pos int) {
			if pos >= leaves && !t.openingKeys[pos-leaves] {
				trial.extraLeaves++
				trial.extraParents += extendOpening(seen, offset+g, pos)
			}
		})
	}
	loads, score := work.selectPrefixes(byTask, s.costs, streamRootBytes, streamNodeBytes, extend, s.prefixEvaluator(tasks, tree[1]))
	for g, best := range loads {
		t := &tasks[g]
		choices := byTask[g]
		if best.roots == 0 {
			continue
		}
		t.boundary.roots = make([]int, 0, best.roots)
		t.boundary.nodes = make([]int, 0, best.leaves+best.parents)
		for _, a := range choices[:best.roots] {
			t.boundary.roots = append(t.boundary.roots, a.root)
		}
		sort.Ints(t.boundary.roots)
		for _, root := range t.boundary.roots {
			walkSubtree(tree, root, func(pos int) {
				t.boundary.nodes = append(t.boundary.nodes, pos)
				if pos >= leaves {
					t.openingKeys[pos-leaves] = true
				}
			})
		}
		sort.Ints(t.boundary.nodes)
		stats.DelegatedNodes += len(t.boundary.nodes)
	}
	for g := range tasks {
		t := &tasks[g]
		t.opens += loads[g].extraLeaves
		t.proofParents += loads[g].extraParents
		t.openingBytes = openingSize(t.opens, t.proofParents)
	}
	stats.EstimatedNS = score
}
