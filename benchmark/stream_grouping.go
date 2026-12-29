package main

import (
	"slices"
	"sort"
)

// Group only transactions connected through declared accounts. Independent
// components can change position without changing any read or write version.
func componentSchedule(in *loadInput, ids []int) ([]int, int, int, bool) {
	blocks := components(ids, versionEdges(in, ids))
	candidate := make([]int, 0, len(ids))
	for _, b := range blocks {
		candidate = append(candidate, b...)
	}
	oldDepth, oldEdges := taskDepth(in, ids)
	newDepth, newEdges := taskDepth(in, candidate)
	if newDepth < oldDepth || newDepth == oldDepth && newEdges < oldEdges {
		return candidate, newDepth, newEdges, true
	}
	return ids, oldDepth, oldEdges, false
}

// The two schedules have identical task sizes. The smaller DAG depth wins,
// and cross-task edge count breaks ties, without looking at realized latency.
func taskDepth(in *loadInput, ids []int) (int, int) {
	last := map[int]int{}
	var edges [committees][committees]bool
	var depths [committees]int
	depth, count := 0, 0
	for i, id := range ids {
		g := i * committees / len(ids)
		depths[g] = max(depths[g], 1)
		t := in.tx[id]
		for _, k := range [2]int{t.from, t.to} {
			if p, ok := last[k]; ok && p != g && !edges[p][g] {
				edges[p][g] = true
				count++
				depths[g] = max(depths[g], depths[p]+1)
			}
			last[k] = g
		}
		depth = max(depth, depths[g])
	}
	return depth, count
}

// Assign entire independent account components to the least loaded lane when
// possible. Large components span adjacent lanes in their original transaction
// order. No lane exceeds the configured bound, including the last window.
func packComponents(blocks [][]int, cap int) [committees][]int {
	var bins [committees][]int
	for _, block := range blocks {
		// Split only when it cannot fit intact. Increasing lane order preserves
		// the version order across all pieces of this component.
		start := 0
		for len(block) > 0 {
			best := -1
			for g := start; g < committees; g++ {
				if len(bins[g])+len(block) <= cap && (best < 0 || len(bins[g]) < len(bins[best])) {
					best = g
				}
			}
			if best >= 0 {
				bins[best] = append(bins[best], block...)
				break
			}
			for start < committees && len(bins[start]) == cap {
				start++
			}
			if start == committees {
				panic("insufficient task capacity")
			}
			n := min(cap-len(bins[start]), len(block))
			bins[start] = append(bins[start], block[:n]...)
			block = block[n:]
			start++
		}
	}
	return bins
}

// Scratch is private to a planning role. Neither prepared tasks nor their
// encoded plans retain any of these arrays across windows.
type planningWorkspace struct {
	tree                                        []streamTree
	epoch                                       uint64
	marked                                      []uint64
	touched                                     []int
	seen                                        []int
	openingEpoch                                int
	index, last, rank, down, assigned, position []int
	keys, prev, next                            [][2]int
	parent, size, wave, pieces, minima          []int
	cutOrder, cutDelta                          []int
	choices                                     [][]subtreeCandidate
	ranked                                      []rankedSubtree
}

func scratchSlice[T any](buf []T, n int) []T {
	if cap(buf) < n {
		return make([]T, n)
	}
	return buf[:n]
}

func (a *planningWorkspace) prepare(n, leaves, transactions int) {
	if len(a.tree) != 2*leaves {
		a.tree = make([]streamTree, 2*leaves)
		a.marked = make([]uint64, 2*leaves)
		a.seen = make([]int, leaves)
		a.last = make([]int, leaves)
	}
	a.index = scratchSlice(a.index, transactions)
	a.rank = scratchSlice(a.rank, n)
	a.down = scratchSlice(a.down, n)
	a.assigned = scratchSlice(a.assigned, n)
	a.position = scratchSlice(a.position, n)
	a.keys = scratchSlice(a.keys, n)
	a.prev = scratchSlice(a.prev, n)
	a.next = scratchSlice(a.next, n)
	a.parent = scratchSlice(a.parent, n)
	a.size = scratchSlice(a.size, n)
	a.wave = scratchSlice(a.wave, n)
	a.pieces = scratchSlice(a.pieces, n)
	a.minima = scratchSlice(a.minima, n)
}

func (a *planningWorkspace) beginGraph(n int) {
	a.epoch++
	if a.epoch == 0 {
		clear(a.marked)
		a.epoch++
	}
	a.touched = a.touched[:0]
	if a.openingEpoch > int(^uint(0)>>1)-2*n-2 {
		clear(a.seen)
		a.openingEpoch = 0
	}
	a.openingEpoch += 2*n + 1
}

func components(ids []int, prev [][2]int) [][]int {
	a := planningWorkspace{parent: make([]int, len(ids)), size: make([]int, len(ids)), pieces: make([]int, len(ids))}
	return a.components(ids, prev)
}

func (a *planningWorkspace) components(ids []int, prev [][2]int) [][]int {
	parent := a.parent
	for i := range parent {
		parent[i] = i
	}
	find := func(a int) int {
		for a != parent[a] {
			parent[a] = parent[parent[a]]
			a = parent[a]
		}
		return a
	}
	for i, pair := range prev {
		for _, p := range pair {
			if p != 0 {
				parent[find(i)] = find(p - 1)
			}
		}
	}
	clear(a.size)
	for i := range ids {
		root := find(i)
		parent[i] = root
		a.size[root]++
		if a.keys != nil {
			k := min(a.keys[i][0], a.keys[i][1])
			if a.size[root] == 1 || k < a.minima[root] {
				a.minima[root] = k
			}
		}
	}
	// One arena for all components, with disjoint capacities. Keep the
	// first occurrence order until the stable size sort.
	arena := a.pieces
	blocks := make([][]int, 0, len(ids))
	for i, id := range ids {
		r := parent[i]
		if n := a.size[r]; n > 0 {
			blocks = append(blocks, arena[:0:n])
			arena = arena[n:]
			a.size[r] = -len(blocks)
		}
		b := -a.size[r] - 1
		blocks[b] = append(blocks[b], id)
	}
	slices.SortStableFunc(blocks, func(a, b []int) int { return len(b) - len(a) })
	return blocks
}

// Each key induces an edge from its last writer, including blind overwrites.
// Relative positions always refer to confirmed order, never transaction IDs.
type versionDAG struct {
	ids     []int
	index   []int
	scratch *planningWorkspace
	prev    [][2]int // one-based predecessor positions, zero for the snapshot
	rank    []int
	longest int
}

func versionEdges(in *loadInput, ids []int) [][2]int {
	prev := make([][2]int, len(ids))
	last := make(map[int]int, len(ids))
	for i, id := range ids {
		tx := in.tx[id]
		prev[i][0] = last[tx.from]
		if tx.from != tx.to {
			prev[i][1] = last[tx.to]
		}
		last[tx.from], last[tx.to] = i+1, i+1
	}
	return prev
}

func (a *planningWorkspace) declaredDAG(in *loadInput, ids []int) versionDAG {
	d := versionDAG{ids: ids, index: a.index, prev: a.prev, rank: a.rank, scratch: a}
	down := a.down
	clear(down)
	for i, id := range ids {
		d.index[id] = i
		tx := in.tx[id]
		a.keys[i] = [2]int{tx.from, tx.to}
		d.prev[i] = [2]int{a.last[tx.from], 0}
		if tx.from != tx.to {
			d.prev[i][1] = a.last[tx.to]
		}
		a.last[tx.from], a.last[tx.to] = i+1, i+1
		d.rank[i] = 1
		for _, p := range d.prev[i] {
			if p != 0 {
				d.rank[i] = max(d.rank[i], d.rank[p-1]+1)
			}
		}
		d.longest = max(d.longest, d.rank[i])
	}
	for _, pair := range a.keys {
		a.last[pair[0]], a.last[pair[1]] = 0, 0
	}
	// The difference between forward and reverse height strictly increases
	// on every version edge. Equal ranks are independent.
	for i := len(ids) - 1; i >= 0; i-- {
		for _, p := range d.prev[i] {
			if p > 0 {
				down[p-1] = max(down[p-1], down[i]+1)
			}
		}
		d.rank[i] -= down[i]
	}
	return d
}

type candidateCost struct {
	Policy                                         string
	Depth, CrossVersions, PeakLoad, DelegatedNodes int
	EstimatedNS                                    float64
}

type planStats struct {
	// Storage, then the ordering replicas. These observations never enter the plan.
	SearchNS, ChargedSearchNS [1 + orderReplicas]int64
	FullReportEdges           bool
	WaveVersionsBefore        int
	Candidates                []candidateCost
	NodesByTask               []int

	Policy                                                         string
	Capacity, Longest, Depth, Edges, CrossVersions, DelegatedNodes int
	Tasks, Lanes                                                   []int
	EstimatedNS                                                    float64
}

// Minimize the number of live versions at each feasible boundary. Reserve
// room for the suffix and keep each prefix within 1/4 of its fair share.
func (d versionDAG) lowCuts(block []int, limit int) [][]int {
	// Sort positions directly so comparisons need no transaction-ID lookup.
	a := d.scratch
	a.cutOrder = scratchSlice(a.cutOrder, len(block))
	positions := a.cutOrder
	for i, id := range block {
		positions[i] = d.index[id]
	}
	slices.SortFunc(positions, func(a, b int) int {
		if d.rank[a] != d.rank[b] {
			return d.rank[a] - d.rank[b]
		}
		return a - b
	})
	order := make([]int, len(block))
	position := a.position
	a.cutDelta = scratchSlice(a.cutDelta, len(order))
	delta := a.cutDelta
	clear(delta)
	for i, pos := range positions {
		order[i] = d.ids[pos]
		position[pos] = i
		for _, p := range d.prev[pos] {
			if p != 0 {
				delta[position[p-1]]++
				delta[i]--
			}
		}
	}
	for i := 1; i < len(delta); i++ {
		delta[i] += delta[i-1]
	}
	parts := make([][]int, 0, (len(order)+limit-1)/limit)
	for len(order) > limit {
		count := (len(order) + limit - 1) / limit
		mean := (len(order) + count - 1) / count
		cut := mean
		lower := max(1, mean-mean/4, len(order)-(count-1)*limit)
		for i := lower; i <= min(limit, mean+mean/4); i++ {
			if delta[i-1] < delta[cut-1] {
				cut = i
			}
		}
		parts = append(parts, order[:cut])
		order, delta = order[cut:], delta[cut:]
	}
	return append(parts, order)
}

// The cut pieces are separate tasks. Only aggregate independent components
// into remaining lane capacity. A lane may run more than one task.
func (d versionDAG) directedPlacement(blocks [][]int, limit int) []loadTask {
	tasks := make([]loadTask, 0, committees)
	var loads [committees]int
	spare := [committees]loadTask{}
	for lane := range spare {
		spare[lane].lane = lane
	}
	for _, b := range blocks {
		parts := [][]int{b}
		if len(b) > limit {
			parts = d.lowCuts(b, limit)
		}
		for _, part := range parts {
			for len(part) > 0 {
				lane := 0
				for g, n := range loads {
					if n < loads[lane] {
						lane = g
					}
				}
				n := min(limit-loads[lane], len(part))
				if n <= 0 {
					panic("insufficient physical lane capacity")
				}
				if len(parts) > 1 || n != len(b) {
					tasks = append(tasks, loadTask{lane: lane, ids: part[:n]})
				} else {
					spare[lane].ids = append(spare[lane].ids, part...)
				}
				part = part[n:]
				loads[lane] += n
			}
		}
	}
	for _, t := range spare {
		if len(t.ids) > 0 {
			tasks = append(tasks, t)
		}
	}
	return tasks
}

func laneTasks(bins [committees][]int) []loadTask {
	ts := make([]loadTask, 0, committees)
	for lane, ids := range bins {
		if len(ids) > 0 {
			ts = append(ts, loadTask{lane: lane, ids: ids})
		}
	}
	return ts
}

// Reconstruct tasks in confirmed order and reject a contraction that reverses
// any version. Each touched leaf records its final one-based writer.
func (d versionDAG) link(ts []loadTask, stats *planStats) {
	a := d.scratch
	a.beginGraph(len(ts))
	base := len(a.tree) / 2
	assigned := a.assigned
	clear(assigned)
	ordered := make([]int, len(d.ids))
	stats.Tasks = make([]int, 0, len(ts))
	stats.Lanes = make([]int, 0, len(ts))
	for g := range ts {
		t := &ts[g]
		for _, id := range t.ids {
			pos := d.index[id]
			if pos >= len(d.ids) || d.ids[pos] != id || assigned[pos] != 0 {
				panic("invalid task coverage")
			}
			assigned[pos] = g + 1
		}
		n := len(t.ids)
		t.ids, ordered = ordered[:0:n], ordered[n:]
		t.initialFrom = map[int]int{}
		t.openingKeys = make(map[int]bool, n)
		t.exports = map[int][]int{}
	}
	for i, id := range d.ids {
		g := assigned[i] - 1
		if g < 0 {
			panic("missing task")
		}
		t := &ts[g]
		t.ids = append(t.ids, id)
		for _, k := range a.keys[i] {
			pos := base + k
			p := -1
			if a.marked[pos] == a.epoch {
				p = a.tree[pos].owner - 1
			} else {
				a.marked[pos] = a.epoch
				a.touched = append(a.touched, pos)
			}
			if p < 0 {
				t.openingKeys[k] = true
			} else if p != g {
				if p > g {
					panic("reversed version dependency")
				}
				t.initialFrom[k] = p
				if len(ts[p].exports[g]) == 0 {
					t.preds = append(t.preds, p)
					ts[p].succ = append(ts[p].succ, g)
				}
				ts[p].exports[g] = append(ts[p].exports[g], k)
				stats.CrossVersions++
			}
			a.tree[pos] = streamTree{owner: g + 1, leaves: 1}
		}
	}
	depth := make([]int, len(ts))
	for g := range ts {
		t := &ts[g]
		slices.Sort(t.preds)
		slices.Sort(t.succ)
		depth[g] = 1
		for _, p := range t.preds {
			depth[g] = max(depth[g], depth[p]+1)
		}
		stats.Depth = max(stats.Depth, depth[g])
		stats.Edges += len(t.preds)
		stats.Tasks = append(stats.Tasks, len(t.ids))
		stats.Lanes = append(stats.Lanes, t.lane)
	}
}

func (s *loadSim) scheduleWindow(w *loadWindow) []loadTask {
	return s.scheduleForRole(w, 0)
}

func (s *loadSim) scheduleForRole(w *loadWindow, role int) []loadTask {
	a := &s.planning[role]
	a.prepare(len(w.ids), s.staged.leaves, len(s.input.tx))
	d := a.declaredDAG(s.input, w.ids)
	blocks := a.components(w.ids, d.prev)
	// Keep the roots until path grouping. Wave generation reuses parent.
	for _, b := range blocks {
		i := d.index[b[0]]
		a.down[i] = a.minima[a.parent[i]]
	}
	width := (len(w.ids) + committees - 1) / committees
	// Only the configured capacity constrains feasibility. A finer grain
	// generates alternative cuts without restricting the locality plan.
	capacity := s.cfg.TaskCapacity
	var best []loadTask
	candidates := make([]candidateCost, 0, 4)
	before := 0
	if s.cfg.Grouping == "components" {
		// A fixed assignment needs neither cut selection nor a projected
		// delivery cost. Construct only its graph and snapshot openings.
		tasks := laneTasks(packComponents(blocks, capacity))
		w.schedule = planStats{Policy: "components", Capacity: capacity, Longest: d.longest,
			FullReportEdges: true, NodesByTask: make([]int, len(tasks))}
		d.link(tasks, &w.schedule)
		a.countOpenings(tasks)
		for i := range tasks {
			t := &tasks[i]
			t.openingBytes = openingSize(t.opens, t.proofParents)
		}
		return tasks
	}
	evaluate := func(policy string, tasks []loadTask) {
		stats := planStats{Policy: policy, Capacity: capacity, Longest: d.longest}
		d.link(tasks, &stats)
		s.placeBoundaries(tasks, a, &stats)
		var load [committees]int
		for _, t := range tasks {
			load[t.lane] += len(t.ids)
		}
		peak := slices.Max(load[:])
		if peak > capacity {
			panic("candidate exceeds committee capacity")
		}
		candidates = append(candidates, candidateCost{
			Policy: policy, Depth: stats.Depth, CrossVersions: stats.CrossVersions,
			PeakLoad: peak, DelegatedNodes: stats.DelegatedNodes, EstimatedNS: stats.EstimatedNS,
		})

		if best == nil || stats.EstimatedNS < w.schedule.EstimatedNS {
			best, w.schedule = tasks, stats
		}
	}
	evaluate("components", laneTasks(packComponents(blocks, capacity)))
	if len(blocks) > 0 && len(blocks[0]) > width {
		// A large component may fit intact and still benefit from a cut.
		// Follow the critical chain when possible. For a single chain,
		// also consider splitting at the equal-share boundary.
		grain := min(capacity, max(width, d.longest))
		if grain >= len(blocks[0]) {
			grain = width
		}
		evaluate("directed", d.directedPlacement(blocks, grain))
		waves := d.wavePlacement(grain)
		refined, count := d.reduceCuts(waves, capacity)
		before = count
		evaluate("waves", refined)
	}
	// Put components with adjacent minimum keys in the same proof batch.
	slices.SortStableFunc(blocks, func(x, y []int) int {
		return a.down[d.index[x[0]]] - a.down[d.index[y[0]]]
	})
	var local [committees][]int
	n := 0
	for _, b := range blocks {
		for _, id := range b {
			local[n/width] = append(local[n/width], id)
			n++
		}
	}
	evaluate("paths", laneTasks(local))
	w.schedule.Candidates = candidates
	w.schedule.WaveVersionsBefore = before
	for _, t := range best {
		w.schedule.NodesByTask = append(w.schedule.NodesByTask, len(t.boundary.nodes))
	}
	return best
}

// Grow maximal connected pieces in a topological wave. When a join would
// overflow its piece, advance just that join and its dependents. Unrelated
// branches can keep growing even after the first committee fills up.
func (d versionDAG) wavePlacement(limit int) []loadTask {
	n := len(d.ids)
	parent, size, wave := d.scratch.parent, d.scratch.size, d.scratch.wave
	clear(wave)
	root := func(i int) int {
		for parent[i] != i {
			parent[i] = parent[parent[i]]
			i = parent[i]
		}
		return i
	}
	highest := 0
	for i, pair := range d.prev {
		parent[i], size[i] = i, 1
		for _, p := range pair {
			if p > 0 {
				wave[i] = max(wave[i], wave[p-1])
			}
		}
		a, b := -1, -1
		for _, p := range pair {
			if p == 0 || wave[p-1] != wave[i] {
				continue
			}
			r := root(p - 1)
			if r == a {
				continue
			}
			if a < 0 {
				a = r
			} else {
				b = r
			}
			size[i] += size[r]
		}
		if size[i] > limit {
			wave[i]++
			size[i] = 1
			highest = max(highest, wave[i])
			continue
		}
		if a >= 0 {
			parent[a] = i
		}
		if b >= 0 {
			parent[b] = i
		}
	}
	// Reserve the largest pieces first so unrelated small branches do
	// not fragment a later critical wave. Spill only when no lane fits.
	pieces := make([][]int, n)
	arena := make([]int, n)
	for i, id := range d.ids {
		r := root(i)
		if pieces[r] == nil {
			pieces[r], arena = arena[:0:size[r]], arena[size[r]:]
		}
		pieces[r] = append(pieces[r], id)
	}
	order := make([]int, 0, n)
	for r, piece := range pieces {
		if piece != nil {
			order = append(order, r)
		}
	}
	sort.SliceStable(order, func(i, j int) bool { return len(pieces[order[i]]) > len(pieces[order[j]]) })
	var loads [committees]int
	bins := make([][committees][]int, highest+1)
	splits := make([][]loadTask, highest+1)
	for _, r := range order {
		j := wave[r]
		piece := pieces[r]
		for len(piece) > 0 {
			lane := 0
			for g, n := range loads {
				if n < loads[lane] {
					lane = g
				}
			}
			// Consolidate small side branches within a wave. Separate
			// independent waves retain their own readiness conditions.
			width := (n + committees - 1) / committees
			for g, b := range bins[j] {
				if len(b) > 0 && len(b)+len(piece) <= width && loads[g]+len(piece) <= limit {
					lane = g
					break
				}
			}
			take := min(len(piece), limit-loads[lane])
			if take <= 0 {
				panic("infeasible wave assignment")
			}
			if take == len(pieces[r]) {
				bins[j][lane] = append(bins[j][lane], piece...)
			} else {
				splits[j] = append(splits[j], loadTask{lane: lane, ids: piece[:take]})
			}
			loads[lane] += take
			piece = piece[take:]
		}
	}
	var tasks []loadTask
	for j, b := range bins {
		tasks = append(tasks, laneTasks(b)...)
		tasks = append(tasks, splits[j]...)
	}
	return tasks
}

// A vertex may move only between its last producer and first consumer. Two
// sweeps remove cross-task version edges without increasing lane capacity.
// Rebuilding from IDs below restores the original order within every task.
func (d versionDAG) reduceCuts(tasks []loadTask, limit int) ([]loadTask, int) {
	owner := d.scratch.assigned
	// Each endpoint is overwritten by at most one next transaction.
	// Two keys leading to the same child still count as two versions.
	next := d.scratch.next
	clear(next)
	moved := false
	var load [committees]int
	for g, t := range tasks {
		load[t.lane] += len(t.ids)
		for _, id := range t.ids {
			i := d.index[id]
			owner[i] = g
			for _, p := range d.prev[i] {
				if p != 0 {
					slot := &next[p-1]
					if slot[0] == 0 {
						slot[0] = i + 1
					} else if slot[1] == 0 {
						slot[1] = i + 1
					} else {
						panic("invalid transfer fan-out")
					}
				}
			}
		}
	}
	// Keep every surviving edge strictly increasing in the original
	// task levels. This prevents a local improvement from adding a round.
	depth := make([]int, len(tasks))
	before := 0
	for g, t := range tasks {
		for _, id := range t.ids {
			for _, p := range d.prev[d.index[id]] {
				if p != 0 && owner[p-1] != g {
					depth[g] = max(depth[g], depth[owner[p-1]]+1)
					before++
				}
			}
		}
	}
	move := func(i int) {
		g := owner[i]
		lo, hi := 0, len(tasks)-1
		var neighbors [4]int
		n := 0
		for _, p := range d.prev[i] {
			if p != 0 {
				lo = max(lo, owner[p-1])
				neighbors[n] = owner[p-1]
				n++
			}
		}
		for _, v := range next[i] {
			if v == 0 {
				break
			}
			child := v - 1
			hi = min(hi, owner[child])
			neighbors[n] = owner[child]
			n++
		}
		count := func(u int) int {
			k := 0
			for _, v := range neighbors[:n] {
				if v == u {
					k++
				}
			}
			return k
		}
		best := g
		for _, u := range neighbors[:n] {
			if u < lo || u > hi || tasks[u].lane != tasks[g].lane && load[tasks[u].lane] >= limit {
				continue
			}
			valid := true
			for _, p := range d.prev[i] {
				if p > 0 && owner[p-1] != u && depth[owner[p-1]] >= depth[u] {
					valid = false
				}
			}
			for _, v := range next[i] {
				if v == 0 {
					break
				}
				child := v - 1
				if owner[child] != u && depth[owner[child]] <= depth[u] {
					valid = false
				}
			}
			if valid && count(u) > count(best) {
				best = u
			}
		}
		if best == g {
			return
		}
		moved = true
		load[tasks[g].lane]--
		load[tasks[best].lane]++
		owner[i] = best
	}
	for i := range owner {
		move(i)
	}
	for i := len(owner) - 1; i >= 0; i-- {
		move(i)
	}
	if !moved {
		return tasks, before
	}
	clear(depth)
	for _, g := range owner {
		depth[g]++
	}
	out := make([]loadTask, len(tasks))
	arena := make([]int, len(d.ids))
	for g, n := range depth {
		out[g].ids, arena = arena[:0:n], arena[n:]
	}
	for i, g := range owner {
		out[g].lane = tasks[g].lane
		out[g].ids = append(out[g].ids, d.ids[i])
	}
	return slices.DeleteFunc(out, func(t loadTask) bool { return len(t.ids) == 0 }), before
}
