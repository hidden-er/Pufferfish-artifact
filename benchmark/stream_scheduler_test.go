package main

import (
	"crypto/ed25519"
	"math/big"
	"math/rand"
	"slices"
	"testing"

	"vldb2027/benchmark/takeover"
)

func TestDirectedSchedulesPreserveVersions(t *testing.T) {
	rng := rand.New(rand.NewSource(43))
	costs := placementCosts{LeafNS: 58, ParentNS: 63, DigestNSPerByte: .4, WorkerOtherNSPerByte: 3, StoreOtherNSPerByte: .1}
	for n := 1; n <= 200; n++ {
		in := &loadInput{tx: make([]loadTx, n)}
		ids := rng.Perm(n)
		for i := range in.tx {
			in.tx[i].from = rng.Intn(20)
			in.tx[i].to = rng.Intn(64)
		}
		s := loadSim{input: in, staged: &loadLedger{leaves: 64}, costs: &costs, cfg: loadConfig{TaskCapacity: (n+committees-1)/committees + n%13, StorageBPS: 25e9, LinkBPS: 1e9, PropagationNS: 2e7}}
		w := &loadWindow{ids: ids}
		tasks := s.scheduleWindow(w)
		var count [committees]int
		byID := map[int]int{}
		for g, task := range tasks {
			if task.openingBytes != proofSize(task.openingKeys, s.staged.leaves) ||
				task.opens != len(task.openingKeys) {
				t.Fatal("opening size differs from the multiproof")
			}
			count[task.lane] += len(task.ids)
			for _, id := range task.ids {
				if _, ok := byID[id]; ok {
					t.Fatal("duplicate transaction")
				}
				byID[id] = g
			}
		}
		for _, candidate := range w.schedule.Candidates {
			if candidate.PeakLoad > s.cfg.TaskCapacity || candidate.EstimatedNS < w.schedule.EstimatedNS {
				t.Fatalf("n=%d, bad choice %+v", n, candidate)
			}
		}
		if len(byID) != n || w.schedule.Capacity != s.cfg.TaskCapacity || slices.Max(count[:]) > w.schedule.Capacity {
			t.Fatalf("n=%d coverage or capacity", n)
		}
		prev := map[int]int{}
		for _, id := range ids {
			g := byID[id]
			for _, k := range []int{in.tx[id].from, in.tx[id].to} {
				p, ok := prev[k]
				if ok && p != g && (p > g || !slices.Contains(tasks[p].exports[g], k) || tasks[g].initialFrom[k] != p) {
					t.Fatal("wrong incoming version")
				}
				prev[k] = g
			}
		}
		seen := map[int]bool{}
		for g, task := range tasks {
			for _, pos := range task.boundary.nodes {
				if seen[pos] || pos >= 64 && (prev[pos-64] != g || !task.openingKeys[pos-64]) {
					t.Fatal("overlap or wrong final writer")
				}
				seen[pos] = true
			}
		}
		if len(seen) != w.schedule.DelegatedNodes {
			t.Fatal("missing delegated node")
		}
		if w.schedule.Policy == "waves" && w.schedule.CrossVersions > w.schedule.WaveVersionsBefore {
			t.Fatal("additional cuts")
		}
	}
}

func TestOrderedPlanNoticeBindsInputAndAssignment(t *testing.T) {
	in := &loadInput{tx: []loadTx{{from: 0, to: 1}, {from: 2, to: 3}, {from: 1, to: 3}}}
	s := loadSim{input: in, staged: &loadLedger{leaves: 4}, costs: &placementCosts{LeafNS: 58, ParentNS: 63, DigestNSPerByte: .4},
		cfg: loadConfig{TaskCapacity: 2, StorageBPS: 25e9, LinkBPS: 1e9, PropagationNS: 2e7}}
	w := loadWindow{id: 8, ids: []int{0, 1, 2}, auth: digest{17}}
	tasks := s.scheduleWindow(&w)
	plan := keccak256(s.encodeTaskPlan(tasks))
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	sig := ed25519.Sign(key, planNotice(&w, plan))
	verify := func(x *loadWindow, d digest) bool {
		return ed25519.Verify(key.Public().(ed25519.PublicKey), planNotice(x, d), sig)
	}
	replica := loadWindow{id: w.id, ids: slices.Clone(w.ids), auth: w.auth}
	derived := keccak256(s.encodeTaskPlan(s.scheduleWindow(&replica)))
	if !verify(&replica, derived) {
		t.Fatal("replicas disagree on the same declarations and profile")
	}
	replica.auth[0]++
	if verify(&replica, derived) || verify(&loadWindow{id: w.id + 1, auth: w.auth}, derived) {
		t.Fatal("notice reused for a different input or window")
	}
	s.cfg.StorageBPS++
	if verify(&w, keccak256(s.encodeTaskPlan(tasks))) {
		t.Fatal("notice reused for a different cost profile")
	}
	s.cfg.StorageBPS--
	tasks[0].lane = (tasks[0].lane + 1) % committees
	if verify(&w, keccak256(s.encodeTaskPlan(tasks))) {
		t.Fatal("notice reused for another assignment")
	}
}

func TestVersionLinkOnlyOpensRequestedKeys(t *testing.T) {
	s := loadSim{keys: new(simKeys)}
	*s.keys = makeSimKeys()
	v := s.taskVerifier(digest{9}, 0)
	task := loadTask{succ: []int{1, 2}, exports: map[int][]int{1: {8}, 2: {12}}}
	vals := map[int]loadAccount{8: {big.NewInt(23), 5}, 12: {big.NewInt(71), 9}}
	sizes := []int{}
	for _, n := range []int{0, 4096} {
		report, id, _ := makeReport(&task, make([]byte, 140+68*n), vals)
		votes := takeover.Proof{}
		for m := range quorum {
			votes[m] = ed25519.Sign(s.keys[m], v.Vote(id, false))
		}
		r := versionDelivery{id, report.commitments, report.versions[0], votes}
		in, _ := r.check(v, 0, &task)
		if len(in.values) != 1 || in.values[8].nonce != 5 {
			t.Fatal("unrequested version")
		}
		sizes = append(sizes, len(r.versions)+len(r.commitments)+proofSizeBytes(votes))
		func() {
			defer func() {
				if recover() == nil {
					t.Fatal("accepted swapped opening")
				}
			}()
			r.check(v, 1, &task)
		}()
	}
	if sizes[0] != sizes[1] {
		t.Fatal("dependency priced by material size")
	}
}

func TestTaskPrefixes(t *testing.T) {
	// The best prefix is longer than 32. The next task must retain that cut
	// and break a tie between two of its own prefixes in favor of the first.
	groups := [][]subtreeCandidate{make([]subtreeCandidate, 70), {{root: 2, leaves: 1}, {root: 1, leaves: 1}}}
	for i := range groups[0] {
		groups[0][i] = subtreeCandidate{root: 70 - i, leaves: 1}
	}
	groups[0][0].leaves = 2
	var tried []int
	eval := func(load []boundaryLoad) float64 {
		a, b := load[0].roots, load[1].roots
		if b == 0 {
			tried = append(tried, a)
			return float64((a-64)*(a-64) + 1)
		}
		if a != 64 {
			t.Fatalf("second task saw prefix %d", a)
		}
		return 0
	}
	cuts, score := selectTaskPrefixes(groups, &placementCosts{LeafNS: 1}, rootBytes, nodeBytes, nil, eval)
	want := make([]int, 33)
	for i := range want {
		want[i] = i
	}
	if !slices.Equal(tried, append(want, 64, 70)) || score != 0 || cuts[0].roots != 64 || cuts[1].roots != 1 {
		t.Fatalf("tried %v, selected %v at %v", tried, cuts, score)
	}
	if groups[0][0].root != 70 || groups[0][1].root != 1 || groups[1][0].root != 1 {
		t.Fatal("expected descending gain and ascending tree position")
	}
}

func TestFixedVersionRecord(t *testing.T) {
	for _, bits := range []int{0, 1, 8, 72, 84, 96} {
		balance := new(big.Int).Lsh(big.NewInt(1), uint(bits))
		balance.Sub(balance, big.NewInt(1))
		wire := appendVersion(nil, 7, loadAccount{balance, 19})
		if len(wire) != 24 {
			t.Fatalf("%d-bit balance used %d bytes", bits, len(wire))
		}
		if got := readVersion(wire, 7); got.nonce != 19 || got.balance.Cmp(balance) != 0 {
			t.Fatal("fixed width version changed the opening")
		}
	}
	defer func() {
		if recover() == nil {
			t.Fatal("balance overflow went undetected")
		}
	}()
	appendVersion(nil, 7, loadAccount{new(big.Int).Lsh(big.NewInt(1), 96), 19})
}

func TestProjectionCostMatchesHashedMessages(t *testing.T) {
	value := loadAccount{new(big.Int).Lsh(big.NewInt(1), 95), 8}
	tasks := []loadTask{
		{succ: []int{1, 2}, exports: map[int][]int{1: {1}, 2: {1, 2}}},
		{preds: []int{0}}, {preds: []int{0}},
	}
	s := loadSim{cfg: loadConfig{LinkBPS: 1e9, PropagationNS: 20e6}}
	edges := s.versionCosts(tasks)
	report, _, hashed := makeReport(&tasks[0], make([]byte, 140), map[int]loadAccount{1: value, 2: {new(big.Int), 0}})
	if edges[0].outgoingHashBytes != hashed-140 {
		t.Fatalf("producer projection and commitment bytes: got %d want %d", edges[0].outgoingHashBytes, hashed-140)
	}
	cumulative := 0
	for i, data := range report.versions {
		want := len(report.commitments) + len(data)
		cumulative += members * (want + 32 + 65)
		if edges[i+1].incomingHashBytes != want || edges[i+1].delays[0] != 20e6+wireNS(cumulative, 1e9) {
			t.Fatalf("wrong projected delivery to successor %d: %+v", i+1, edges[i+1])
		}
	}
	if edges[1].outgoingHashBytes != 32 {
		t.Fatal("a sink also hashes its one-entry commitment vector")
	}
}

func TestMaterialCostIsolatedFromVersionLink(t *testing.T) {
	w := simWindow(4, committees, 2)
	g := versionGraph(&w)
	cfg := deployment{StorageBPS: 25e9, LinkBPS: 1e9, PropagationNS: 2e7}
	cost := placementCosts{ParentNS: 60, LeafNS: 50}
	work := placementWork{}
	work.materialByTask[0] = 1000000
	if dependencyScore(&g, &w, &cost, cfg)(work) != 0 {
		t.Fatal("node bytes on dependency path")
	}
	work.materialByTask[1] = 1000000
	if got := dependencyScore(&g, &w, &cost, cfg)(work); got != 320000 {
		t.Fatalf("wrong storage cost %g", got)
	}
}

// Every transaction touches the same account. The full component is feasible
// exactly when the configured per-committee capacity covers the whole chain.
func TestWholeComponentCompetesWithCuts(t *testing.T) {
	in := &loadInput{tx: make([]loadTx, 100)}
	ids := make([]int, len(in.tx))
	for i := range ids {
		in.tx[i].to, ids[i] = i+1, i
	}
	costs := placementCosts{LeafNS: 58, ParentNS: 63, DigestNSPerByte: .4, WorkerOtherNSPerByte: 3, StoreOtherNSPerByte: .1}
	for _, capacity := range []int{100, max(20, (100+committees-1)/committees)} {
		s := loadSim{input: in, staged: &loadLedger{leaves: 128}, costs: &costs, cfg: loadConfig{TaskCapacity: capacity, StorageBPS: 25e9, LinkBPS: 1e9, PropagationNS: 2e7}}
		w := &loadWindow{ids: ids}
		s.scheduleWindow(w)
		stats := w.schedule
		offers := map[string]candidateCost{}
		for _, c := range stats.Candidates {
			if c.PeakLoad > capacity || c.EstimatedNS < stats.EstimatedNS {
				t.Fatalf("invalid selection at capacity %d: %+v", capacity, stats)
			}
			offers[c.Policy] = c
		}
		if len(offers) != 4 || offers["components"].PeakLoad != capacity || offers["directed"].Depth < 2 || offers["waves"].Depth < 2 {
			t.Fatalf("absent or infeasible candidate at capacity %d: %+v", capacity, offers)
		}
		if capacity == len(ids) && (stats.Policy != "components" || stats.Depth != 1 || stats.CrossVersions != 0) {
			t.Fatalf("unnecessary split of a serial chain: %+v", stats)
		}
	}
}

// Independent branches share one final join. The same component fits a single
// committee in both cases. Only the modeled cost of crossing an edge changes.
func TestBranchCutCompetesAtWindowCapacity(t *testing.T) {
	const branches, length = 8, 100
	in := &loadInput{}
	for branch := range branches {
		for i := range length {
			in.tx = append(in.tx, loadTx{from: branch, to: branches + branch*length + i})
		}
	}
	for branch := 1; branch < branches; branch++ {
		in.tx = append(in.tx, loadTx{from: branch, to: 0})
	}
	ids := make([]int, len(in.tx))
	for i := range ids {
		ids[i] = i
	}
	costs := placementCosts{LeafNS: 58, ParentNS: 63, DigestNSPerByte: .4, WorkerOtherNSPerByte: 3, StoreOtherNSPerByte: .1}
	s := loadSim{input: in, staged: &loadLedger{leaves: 1024}, costs: &costs,
		cfg: loadConfig{TaskCapacity: len(ids), StorageBPS: 25e9, LinkBPS: 1e9}}
	for _, propagation := range []int64{1000, 20e6} {
		s.cfg.PropagationNS = propagation
		w := &loadWindow{ids: ids}
		s.scheduleWindow(w)
		q := w.schedule
		if q.Candidates[0].PeakLoad != len(ids) || q.Capacity != len(ids) {
			t.Fatal("the intact component must remain eligible")
		}
		if propagation == 1000 && (q.Policy != "waves" && q.Policy != "directed" || q.CrossVersions == 0) {
			t.Fatalf("parallel branches should split at low propagation delay: %+v", q)
		}
		if propagation == 20e6 && q.Policy != "components" {
			t.Fatalf("long propagation should favor locality: %+v", q)
		}
	}
}

func TestPlanScratchIsRolePrivate(t *testing.T) {
	rng := rand.New(rand.NewSource(48))
	in := &loadInput{tx: make([]loadTx, 500)}
	for i := range in.tx {
		in.tx[i].from = rng.Intn(64)
		in.tx[i].to = rng.Intn(512)
	}
	costs := placementCosts{LeafNS: 91, ParentNS: 122, DigestNSPerByte: .5, WorkerOtherNSPerByte: 1.2, StoreOtherNSPerByte: .3}
	s := loadSim{input: in, staged: &loadLedger{leaves: 1024}, costs: &costs,
		cfg: loadConfig{TaskCapacity: 500, LinkBPS: 1e9, StorageBPS: 25e9, PropagationNS: 2e7}}
	ids := rng.Perm(len(in.tx))
	retained := s.scheduleWindow(&loadWindow{ids: ids})
	original := keccak256(s.encodeTaskPlan(retained))
	for _, n := range []int{5, 321, 17, 490, 1, 500} {
		s.cfg.TaskCapacity = max(40, (n+committees-1)/committees)
		fresh := loadSim{input: in, staged: s.staged, costs: &costs, cfg: s.cfg}
		w := loadWindow{ids: ids[:n]}
		want := keccak256(fresh.encodeTaskPlan(fresh.scheduleWindow(&w)))
		for i := range s.planning {
			other := loadWindow{ids: ids[:n]}
			tasks := s.scheduleForRole(&other, i)
			if keccak256(s.encodeTaskPlan(tasks)) != want || !slices.Equal(other.schedule.Candidates, w.schedule.Candidates) {
				t.Fatalf("role %d retained stale state at length %d", i, n)
			}
			if i > 0 && &s.planning[i].tree[0] == &s.planning[0].tree[0] {
				t.Fatal("shared search state")
			}
		}
	}
	s.cfg.TaskCapacity = 500
	if keccak256(s.encodeTaskPlan(retained)) != original {
		t.Fatal("prepared task mutated by later search")
	}
}

func TestIncrementalPrefixScore(t *testing.T) {
	s := loadSim{costs: &placementCosts{LeafNS: 91, ParentNS: 122, DigestNSPerByte: .5, WorkerOtherNSPerByte: 1.2, StoreOtherNSPerByte: .3},
		cfg: loadConfig{LinkBPS: 1e9, StorageBPS: 25e9, PropagationNS: 2e7}}
	tasks := []loadTask{
		{lane: 0, succ: []int{2}, exports: map[int][]int{2: {1}}, opens: 8, proofParents: 21},
		{lane: 1, succ: []int{2}, exports: map[int][]int{2: {2}}, opens: 9, proofParents: 16},
		{lane: 0, preds: []int{0, 1}, opens: 1, proofParents: 8},
	}
	total := streamTree{leaves: 18, parents: 40}
	score := s.prefixEvaluator(tasks, total)
	cuts := make([]boundaryLoad, len(tasks))
	for g := range tasks {
		for n := 1; n <= 4; n++ {
			cuts[g] = boundaryLoad{n, n + 1, n, 1, 2}
			got := score(g, cuts)
			if want := s.prefixEvaluator(tasks, total)(0, cuts); got != want {
				t.Fatalf("g=%d prefix=%d got %g want %g", g, n, got, want)
			}
		}
		cuts[g] = boundaryLoad{1, 2, 1, 1, 2}
	}
}

func TestStreamedCertification(t *testing.T) {
	accounts := []loadAccount{{big.NewInt(30), 0}, {big.NewInt(45), 0}}
	ledger := newLoadLedger(accounts)
	s := loadSim{committed: ledger, input: &loadInput{tx: []loadTx{
		{from: 0, to: 1, amount: big.NewInt(2)}, {from: 1, to: 1, amount: big.NewInt(7)}, {from: 1, to: 0, amount: big.NewInt(5)},
	}}}
	w := loadWindow{ids: []int{0, 1, 2}}
	task := loadTask{ids: w.ids, succ: []int{1, 2}, exports: map[int][]int{1: {1, 0}, 2: {1}}}
	keys, wire := snapshotBundle(ledger, map[int]bool{0: true, 1: true})
	root := ledger.nodes[1]
	leader, _, hashes := s.computeTask(&w, 0, &task, keys, wire, root, nil, true)
	peer, _, peerHashes := s.computeTask(&w, 0, &task, keys, wire, root, nil, false)
	s.cfg.Grouping = "components"
	full, _, _ := s.computeTask(&w, 0, &task, keys, wire, root, nil, true)
	if peer.id != leader.id || hashes != peerHashes || peer.report.versions != nil ||
		len(leader.report.versions) != 2 || !slices.Equal(leader.header, full.header) ||
		full.id != keccak256(full.header) || len(full.report.commitments) != 0 {
		t.Fatal("materialized, streamed or full reports disagree")
	}
	if len(full.header) != 140+52*len(w.ids) || cap(full.header) != len(full.header) {
		t.Fatal("report size")
	}
	decoded := decodeTaskReport(peer.header, &w, 0, &task, root, peer.id, s.input, true)
	if decoded.values[0].balance.Int64() != 33 || decoded.values[1].balance.Int64() != 42 {
		t.Fatal("wrong final versions")
	}
	_, id, n := commitReport(&task, peer.header, decoded.values, false)
	if id != leader.id || n != hashes {
		t.Fatal("receiver digest or hash count")
	}
	defer func() {
		if recover() == nil {
			t.Fatal("accepted corrupt overwritten slot")
		}
	}()
	peer.header[115] ^= 1
	decodeTaskReport(peer.header, &w, 0, &task, root, peer.id, s.input, true)
}

func TestCertifiedStorageAndNotices(t *testing.T) {
	keys := makeSimKeys()
	for _, grouping := range []string{"", "components"} {
		s := loadSim{name: "ours", keys: &keys, costs: &placementCosts{}, cfg: loadConfig{Causal: true, CPUFactor: 1, Grouping: grouping, Cost: "p50"},
			net:     simNetwork{bps: 1e9, storageBPS: 25e9, free: map[int]int64{}, cpuFree: map[int]int64{}},
			service: map[string]map[string]float64{"persist_and_sign": {"p50": 23}, "replica_verify_checkpoint_store": {"p50": 1000}, "verify_durable": {"p50": 1}}}
		w := &loadWindow{inputQC: 1}
		s.dispatchInputQC(w)
		w.preparedTasks = []loadTask{{lane: 1}, {lane: 1}}
		for i := range w.approvalReady {
			w.approvalReady[i].set()
		}
		s.net.drain()
		if len(s.net.messages) != orderReplicas*members || !w.orderMemberReady[1][0].ready || w.orderMemberReady[0][0].ready {
			t.Fatal("wrong plan notice recipients")
		}
		s.replicateWindow(w, storagePID)
		s.net.drain()
		var charges [storeReplicas]int64
		for _, c := range s.net.cpu {
			if c.Stage == "recover_and_fsync" {
				charges[c.Node-storagePID] += c.RawNS
			}
		}
		if charges != [storeReplicas]int64{23, 73, 73} || !w.durable {
			t.Fatalf("checkpoint service %v", charges)
		}
		s.committed = newLoadLedger([]loadAccount{{big.NewInt(1), 0}, {big.NewInt(2), 0}})
		s.input = &loadInput{tx: []loadTx{{from: 0, to: 1}}}
		w = &loadWindow{ids: []int{0}, accepted: []int{0}}
		s.executeCertified(w, []loadTask{{ids: w.ids, openingKeys: map[int]bool{0: true, 1: true}}})
		s.net.drain()
		var opens, proofs int
		for _, msg := range s.net.messages {
			switch msg.Kind {
			case "Openings":
				opens++
			case "RootBoundaryProof":
				if opens != members {
					t.Fatal("boundary proof queued ahead of execution inputs")
				}
				proofs++
			}
		}
		if proofs != orderReplicas {
			t.Fatal("missing boundary proof")
		}
	}
}
