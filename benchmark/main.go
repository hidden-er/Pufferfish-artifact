package main

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"math/rand"
	"os"
	"runtime"
	"slices"
	"sort"
	"time"

	"golang.org/x/crypto/sha3"
)

const layoutSeed = 2027

type workload struct {
	transfersEach, subtreeLeaves int
}

var original = workload{transfersEach: 10, subtreeLeaves: 16}

func (load workload) leaves() int {
	return fixtureWidth * load.subtreeLeaves
}

func makeWindow(load workload, scattered bool) window {
	if scattered {
		return makeWindowLayout(load, 0)
	}
	return makeWindowLayout(load, committees)
}

func makeWindowLayout(load workload, scatterFrom int) window {
	var w window
	w.tasks = layoutTasks(load, scatterFrom)
	payerValues := make([]uint64, load.leaves())
	for _, task := range w.tasks {
		for _, tx := range task {
			payerValues[tx.payer] = 100
		}
	}
	start := &snapshot{debits: treeFromValues(payerValues), credits: treeFromValues(make([]uint64, load.leaves()))}
	w.initial = start
	scope := sha3.NewLegacyKeccak256()
	scope.Write(start.debits.nodes[1][:])
	scope.Write(start.credits.nodes[1][:])
	for _, task := range w.tasks {
		for _, tx := range task {
			var positions [4]byte
			binary.BigEndian.PutUint16(positions[:2], uint16(tx.payer))
			binary.BigEndian.PutUint16(positions[2:], uint16(tx.recipient))
			scope.Write(positions[:])
		}
	}
	scope.Sum(w.scope[:0])
	return w
}

// layoutTasks maps deterministic fixture transfers to their account keys independently of state.
func layoutTasks(load workload, scatterFrom int) [committees][]transfer {
	var tasks [committees][]transfer
	targets := make([]int, 0, committees*load.transfersEach)
	for task := range tasks {
		for i := 0; i < load.transfersEach; i++ {
			targets = append(targets, task*load.subtreeLeaves+i)
		}
	}
	if scatterFrom < committees {
		rng := rand.New(rand.NewSource(layoutSeed))
		tail := targets[scatterFrom*load.transfersEach:]
		rng.Shuffle(len(tail), func(i, j int) { tail[i], tail[j] = tail[j], tail[i] })
	}
	for task := range tasks {
		tasks[task] = make([]transfer, load.transfersEach)
		for i := range tasks[task] {
			tasks[task][i] = transfer{payer: task*load.subtreeLeaves + i, recipient: targets[task*load.transfersEach+i]}
		}
	}
	return tasks
}

func serialReference(w *window) snapshot {
	debits := slices.Clone(w.initial.debits.values)
	credits := slices.Clone(w.initial.credits.values)
	for _, transfers := range w.tasks {
		for _, tx := range transfers {
			debits[tx.payer]--
			credits[tx.recipient]++
		}
	}
	return snapshot{debits: treeFromValues(debits), credits: treeFromValues(credits)}
}

func (s *snapshot) equal(other *snapshot) bool {
	return s.debits.equal(&other.debits) && s.credits.equal(&other.credits)
}

type runStats struct {
	elapsed, planning, committees, slowestCommitteeBuild time.Duration
	verify, install, debitTree, creditTree               time.Duration
	wireBytes, boundaries, workerHashes, storageHashes   int
	workerFinish                                         [committees]time.Duration
	workerLeaves, workerNodes, materialBytes             [committees]int
	oldRootHashes, debitHashes                           int
}

// Provision scratch once for both paths, while measuring per-window resets,
// the snapshot copy, packet encoding and the rest of the processing.
type workspace struct {
	tasks   [committees]taskScratch
	output  collected
	next    snapshot
	planner adaptivePlanner
}

func newWorkspace(leaves int) workspace {
	scratch := workspace{
		output: newCollected(leaves),
		next:   snapshot{debits: emptyTree(leaves), credits: emptyTree(leaves)},
	}
	for task := range scratch.tasks {
		scratch.tasks[task] = newTaskScratch(leaves)
	}
	return scratch
}

func runWindow(w *window, variant mode, keys *[committees]signer, scratch *workspace) (runStats, error) {
	return runWindowWithPolicy(w, variant, keys, scratch, nil)
}

func runWindowWithPolicy(w *window, variant mode, keys *[committees]signer, scratch *workspace, policy *placementCosts) (runStats, error) {
	start := time.Now()
	var p plan
	var stats runStats
	switch variant {
	case spliceSubtrees:
		p = planSubtrees(w)
		stats.planning = time.Since(start)
	case adaptiveUpdate, adaptivePrefixUpdate:
		p = scratch.planner.plan(w, policy, variant == adaptivePrefixUpdate)
		stats.planning = time.Since(start)
	}

	stageStart := time.Now()
	var finished [committees]chan taskResult
	for task := range finished {
		finished[task] = make(chan taskResult, 1)
		go func(task int) {
			result := executeTask(w, task, variant, &p.tasks[task], &keys[task], &scratch.tasks[task])
			if policy != nil {
				result.finish = time.Since(stageStart)
			}
			finished[task] <- result
		}(task)
	}
	var results [committees]taskResult
	for task, done := range finished {
		results[task] = <-done
		stats.wireBytes += len(results[task].packet)
		stats.boundaries += len(p.tasks[task].roots)
		stats.workerHashes += results[task].hashes
		stats.slowestCommitteeBuild = max(stats.slowestCommitteeBuild, results[task].build)
	}
	stats.committees = time.Since(stageStart)

	if err := installWindow(w, variant, keys, scratch, &p, &results, &stats); err != nil {
		return stats, err
	}
	stats.elapsed = time.Since(start)
	if policy != nil {
		for task, result := range results {
			stats.workerFinish[task] = result.finish
			stats.materialBytes[task] = len(result.packet) - signatureBytes
			stats.workerNodes[task] = len(p.tasks[task].nodes)
			// Node positions are in ascending order, with leaves after all parents.
			cut, _ := slices.BinarySearch(p.tasks[task].nodes, len(w.initial.credits.values))
			stats.workerLeaves[task] = stats.workerNodes[task] - cut
		}
	}
	return stats, nil
}

func installWindow(w *window, variant mode, keys *[committees]signer, scratch *workspace, p *plan, results *[committees]taskResult, stats *runStats) error {
	stageStart := time.Now()
	outputs := &scratch.output
	clear(outputs.debits.touched)
	clear(outputs.credits.touched)
	for task, result := range results {
		if err := outputs.verifyPacket(w, task, variant, &p.tasks[task], &keys[task], result.packet); err != nil {
			return err
		}
	}
	if stats.boundaries > 0 {
		old := w.initial.credits.nodes
		var reconstructed digest
		if p.cut != nil {
			reconstructed, stats.oldRootHashes = p.oldMixedRoot(1, old, outputs.oldRoots)
		} else {
			reconstructed = p.oldRoot(1, old, outputs.oldRoots)
		}
		if reconstructed != old[1] {
			return fmt.Errorf("recipient boundary does not reconstruct the snapshot root")
		}
	}
	stats.verify = time.Since(stageStart)

	stageStart = time.Now()
	next := &scratch.next
	next.debits.copyFrom(&w.initial.debits)
	next.credits.copyFrom(&w.initial.credits)
	for _, transfers := range w.tasks {
		for _, tx := range transfers {
			next.debits.values[tx.payer] = outputs.debits.values[tx.payer]
			next.credits.values[tx.recipient] = outputs.credits.values[tx.recipient]
		}
	}
	for _, task := range p.tasks {
		for _, pos := range task.nodes {
			next.credits.nodes[pos] = outputs.newNodes[pos]
		}
	}
	stats.install = time.Since(stageStart)

	stageStart = time.Now()
	_, stats.debitHashes = outputs.debits.rebuild(1, w.initial.debits.nodes, next.debits.nodes)
	stats.debitTree = time.Since(stageStart)

	stageStart = time.Now()
	switch {
	case stats.boundaries == 0:
		_, stats.storageHashes = outputs.credits.rebuild(1, w.initial.credits.nodes, next.credits.nodes)
	case p.cut != nil:
		stats.storageHashes = p.composeMixed(1, &outputs.credits, next.credits.nodes)
	default:
		stats.storageHashes = p.compose(1, next.credits.nodes)
		stats.oldRootHashes = stats.storageHashes
	}
	stats.creditTree = time.Since(stageStart)
	return nil
}

type quantiles struct {
	P50 float64 `json:"p50"`
	P95 float64 `json:"p95"`
}

func distribution(values []float64) quantiles {
	sort.Float64s(values)
	at := func(fraction float64) float64 {
		index := fraction * float64(len(values)-1)
		lower := int(index)
		part := index - float64(lower)
		return values[lower] + part*(values[min(lower+1, len(values)-1)]-values[lower])
	}
	return quantiles{P50: at(0.50), P95: at(0.95)}
}

type variantReport struct {
	Bytes         int                  `json:"packet_bytes_including_signatures"`
	BoundaryRoots int                  `json:"certified_recipient_subtree_roots"`
	WorkerHashes  int                  `json:"committee_recipient_hashes_total"`
	StorageHashes int                  `json:"storage_recipient_hashes"`
	Microseconds  map[string]quantiles `json:"microseconds"`
}

func summarize(samples []runStats) variantReport {
	metrics := []struct {
		name    string
		extract func(runStats) time.Duration
	}{
		{"window_to_snapshot", func(s runStats) time.Duration { return s.elapsed }},
		{"boundary_planning", func(s runStats) time.Duration { return s.planning }},
		{"committee_stage_wall", func(s runStats) time.Duration { return s.committees }},
		{"slowest_committee_recipient_tree", func(s runStats) time.Duration { return s.slowestCommitteeBuild }},
		{"storage_verify", func(s runStats) time.Duration { return s.verify }},
		{"storage_install", func(s runStats) time.Duration { return s.install }},
		{"storage_debit_tree", func(s runStats) time.Duration { return s.debitTree }},
		{"storage_recipient_tree", func(s runStats) time.Duration { return s.creditTree }},
	}
	timing := make(map[string]quantiles, len(metrics))
	for _, metric := range metrics {
		values := make([]float64, len(samples))
		for i, sample := range samples {
			values[i] = float64(metric.extract(sample)) / float64(time.Microsecond)
		}
		timing[metric.name] = distribution(values)
	}
	first := samples[0]
	return variantReport{
		Bytes: first.wireBytes, BoundaryRoots: first.boundaries,
		WorkerHashes: first.workerHashes, StorageHashes: first.storageHashes,
		Microseconds: timing,
	}
}

type layoutReport struct {
	Name          string        `json:"layout"`
	DebitRoot     string        `json:"reference_debit_root"`
	RecipientRoot string        `json:"reference_recipient_root"`
	Batch         variantReport `json:"batch"`
	Splice        variantReport `json:"splice"`
	PairedDeltaUS quantiles     `json:"paired_splice_minus_batch_us"`
	SpliceFaster  int           `json:"pairs_with_faster_splice"`
}

// Count touched ancestors above the active committee subtrees. Empty
// siblings in a sparse fixture do not require a new hash.
func clusteredAncestors() int {
	total := 0
	for stride := 2; stride <= fixtureWidth; stride *= 2 {
		total += (committees + stride - 1) / stride
	}
	return total
}

func measure(load workload, iterations, warmups int) ([]layoutReport, error) {
	keys := benchmarkKeys()
	scratch := newWorkspace(load.leaves())
	names := []string{"clustered"}
	windows := []window{makeWindow(load, false)}
	if load == original {
		names = append(names, "scattered")
		windows = append(windows, makeWindow(load, true))
	}
	reference := serialReference(&windows[0])
	if len(windows) > 1 {
		scattered := serialReference(&windows[1])
		if !reference.equal(&scattered) {
			return nil, fmt.Errorf("layouts changed the set of modified leaves")
		}
	}
	clusteredStorageHashes := clusteredAncestors()
	clusteredWorkerHashes := 0
	for stride := 1; stride <= load.subtreeLeaves; stride *= 2 {
		clusteredWorkerHashes += committees * ((load.transfersEach + stride - 1) / stride)
	}
	totalHashes := clusteredWorkerHashes + clusteredStorageHashes
	allSamples := make([][2][]runStats, len(windows))
	for iteration := -warmups; iteration < iterations; iteration++ {
		for i := range windows {
			layout := (i + (iteration+warmups)%2) % len(windows)
			for j := 0; j < 2; j++ {
				variant := mode((j + (iteration+warmups)%2) % 2)
				stats, err := runWindow(&windows[layout], variant, &keys, &scratch)
				if err != nil {
					return nil, err
				}
				// Check all installed values and node hashes outside the timed section.
				if !scratch.next.equal(&reference) {
					return nil, fmt.Errorf("layout %d mode %d: installed snapshot differs from serial reference", layout, variant)
				}
				if stats.workerHashes+stats.storageHashes != totalHashes ||
					(variant == spliceSubtrees && layout == 0 &&
						(stats.workerHashes != clusteredWorkerHashes || stats.storageHashes != clusteredStorageHashes ||
							stats.boundaries != committees)) {
					return nil, fmt.Errorf("layout %d mode %d: unexpected hash partition", layout, variant)
				}
				if iteration >= 0 {
					allSamples[layout][variant] = append(allSamples[layout][variant], stats)
				}
			}
		}
	}

	var reports []layoutReport
	for i, name := range names {
		batch, splice := allSamples[i][batchUpdate], allSamples[i][spliceSubtrees]
		diff := make([]float64, iterations)
		faster := 0
		for trial, a := range batch {
			diff[trial] = float64(splice[trial].elapsed-a.elapsed) / float64(time.Microsecond)
			if diff[trial] < 0 {
				faster++
			}
		}
		reports = append(reports, layoutReport{
			Name: name, DebitRoot: hex.EncodeToString(reference.debits.nodes[1][:]),
			RecipientRoot: hex.EncodeToString(reference.credits.nodes[1][:]),
			Batch:         summarize(batch), Splice: summarize(splice),
			PairedDeltaUS: distribution(diff), SpliceFaster: faster,
		})
	}
	return reports, nil
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "native-app" {
		if err := nativeTool(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	topology := flag.Bool("topology", false, "print the compiled role counts and thresholds")
	samples := flag.Int("samples", 500, "timed pairs per layout")
	warmups := flag.Int("warmup", 30, "warm-up pairs per layout")
	dense := flag.Int("dense-leaves", 0, "updated leaves per task in the dense layout (64, 256, or 1024; 0 runs the original layouts)")
	adaptive := flag.Bool("adaptive", false, "run the adaptive placement experiment")
	rounds := flag.Int("rounds", 1, "measurement rounds for the adaptive experiment")
	systemComparison := flag.String("compare-protocols", "", "compare the three normal-case protocol paths")
	chain := flag.Bool("chained-windows", false, "feed each published state into the next protocol comparison window")
	placementOracle := flag.Bool("placement-oracle", false, "enumerate the isolated planner objective")
	slotBridge := flag.String("slot-bridge", "", "predict the measured native OC slots from the shared-clock service table")
	loadProtocol := flag.String("load-protocol", "", "select a protocol for a paired load ablation")
	priceOut := flag.Bool("calibrate-pricing", false, "measure and print topology-specific placement costs")
	pricePath := flag.String("load-pricing", "", "reuse calibrated placement costs within a sweep")
	probeArchive := flag.String("probe-archive", "", "measure concurrent recoverable archive writes")
	archiveFile := flag.String("load-archive", "", "archive service samples for the voter-local deployment")
	onlyFolium := flag.Bool("folium-only", false, "run Folium cells of a shared load sweep")
	historyRecover := flag.Int("folium-recover", -1, "reopen an historical follower database and verify all accounts")
	historyWorker := flag.Int("folium-worker", -1, "serve a physical historical Folium follower")
	capture := flag.String("folium-capture", "", "measure and archive native Folium services for these cases")
	loadStore := flag.String("load-store", "", "v1 chain append service observations")
	loadService := flag.String("load-service", "comparison/load/service.json", "measured protocol service times")
	sharedLoad := flag.String("shared-load", "", "run a shared-clock protocol load sweep")
	loadCSV := flag.String("load-csv", "", "historical transaction CSV for the shared clock")
	jointSlots := flag.String("porygon-order-slots", "", "compare isolated and joint Porygon OC proposals")
	placementOnly := flag.String("placement-only", "", "isolate placement work using the given deployment configuration")
	simulation := flag.String("distributed", "", "run a distributed simulation from this JSON configuration")
	outDir := flag.String("sim-output", "distributed/results", "new directory for simulation samples and summary")
	flag.Parse()
	if *priceOut {
		if err := writeStreamPrices(os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if *topology {
		if err := json.NewEncoder(os.Stdout).Encode(map[string]int{
			"committees": committees, "members": members, "quorum": quorum,
			"ordering": orderReplicas, "order_quorum": orderQuorum, "storage": storeReplicas,
			"storage_pid": storagePID, "order_pid": orderPID, "publisher_pid": publisherPID,
			"execution_nodes": storagePID, "protocol_nodes": publisherPID + 1,
		}); err != nil {
			panic(err)
		}
		return
	}
	if *placementOracle {
		if err := runPlacementOracle(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if *slotBridge != "" {
		if err := runSlotBridge(*slotBridge); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if *chain && *systemComparison == "" {
		fmt.Fprintln(os.Stderr, "-chained-windows requires -compare-protocols")
		os.Exit(2)
	}
	if *historyRecover >= 0 {
		if err := historicalRecover(*historyRecover); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if *historyWorker >= 0 {
		if err := historicalWorker(*historyWorker); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if *capture != "" {
		if err := captureFolium(*capture, *loadCSV); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if *probeArchive != "" {
		if err := sampleLocalArchives(*probeArchive); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if *archiveFile != "" {
		if err := loadArchiveCurve(*archiveFile); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
	if *sharedLoad != "" {
		if err := runSharedLoad(*sharedLoad, *loadCSV, *outDir, *loadService, *loadStore, *pricePath, *onlyFolium, *loadProtocol); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if *systemComparison != "" {
		if err := runProtocolComparison(*systemComparison, *outDir, *chain); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if *jointSlots != "" {
		if err := runSlotComparison(*jointSlots, *outDir); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if *placementOnly != "" {
		if err := runPlacementOnly(*placementOnly, *outDir); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if *simulation != "" {
		if err := runDistributed(*simulation, *outDir); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if *samples < 1 || *warmups < 0 {
		fmt.Fprintln(os.Stderr, "samples must be positive and warmup nonnegative")
		os.Exit(2)
	}
	if *adaptive {
		if err := runAdaptiveExperiment(*samples, *warmups, *rounds); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	load := original
	switch *dense {
	case 0:
	case 64, 256, 1024:
		load = workload{transfersEach: *dense, subtreeLeaves: *dense}
	default:
		fmt.Fprintln(os.Stderr, "dense-leaves must be 64, 256, 1024 or 0")
		os.Exit(2)
	}
	layouts, err := measure(load, *samples, *warmups)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	calibration := calibrateHash()
	output := struct {
		Go              string          `json:"go"`
		Platform        string          `json:"platform"`
		GOMAXPROCS      int             `json:"gomaxprocs"`
		Samples         int             `json:"samples_per_layout"`
		Warmups         int             `json:"warmups_per_layout"`
		Seed            int             `json:"layout_seed"`
		Transfers       int             `json:"transfers"`
		Leaves          int             `json:"leaves_per_tree"`
		Subtree         int             `json:"leaves_per_subtree"`
		Layouts         []layoutReport  `json:"layouts"`
		HashCalibration hashCalibration `json:"hash_calibration"`
	}{
		Go: runtime.Version(), Platform: runtime.GOOS + "/" + runtime.GOARCH,
		GOMAXPROCS: runtime.GOMAXPROCS(0), Samples: *samples, Warmups: *warmups,
		Seed: layoutSeed, Transfers: load.transfersEach * committees, Leaves: load.leaves(),
		Subtree: load.subtreeLeaves, Layouts: layouts, HashCalibration: calibration,
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(output); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
