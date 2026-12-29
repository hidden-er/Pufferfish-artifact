package main

import (
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"runtime"
	"time"
)

// Measure one member's incremental work with the stream encoders. The
// common transaction prefix is identical in both arms. No goroutine fan-out,
// committee barrier or topology-dependent queue is part of this unit cost.
func singleMemberPrice(c *hashCalibration) float64 {
	const leaves, samples = 128, 40
	values := make(map[int]loadAccount, leaves)
	old := map[int]digest{1: {}}
	plans := [2]taskPlan{{}, {roots: []int{1}, nodes: make([]int, 2*leaves-1)}}
	for i := range plans[1].nodes {
		plans[1].nodes[i] = i + 1
	}
	for i := range leaves {
		values[i] = loadAccount{big.NewInt(int64(1000000000 + i)), uint64(i)}
	}
	var times [2]int64
	var deltas [samples]float64
	for pair := -10; pair < samples; pair++ {
		for i := range plans {
			k := (pair + i) & 1
			start := time.Now()
			o := newTaskOutput(leaves, 0, &plans[k])
			o.header = o.header[:108+(4+2*versionBytes)*leaves]
			o.appendMaterial(&plans[k], values, old, leaves)
			hashTimingSink = keccak256(o.header)
			times[k] = time.Since(start).Nanoseconds()
		}
		if pair >= 0 {
			deltas[pair] = float64(times[1] - times[0])
		}
	}
	// Isolate encoding work because the scheduler prices the measured hash calls separately.
	rawDigest := func(n int) float64 {
		data := make([]byte, n)
		return benchmarkHashCall(func() digest { return keccak256(data) }, max(256, (4<<20)/(n+32)))
	}
	nodes := streamNodeBytes * len(plans[1].nodes)
	header := 140 + (4+2*versionBytes)*leaves
	hashes := c.treeNS(leaves, leaves-1) + rawDigest(nodes) - rawDigest(0) +
		rawDigest(header+streamRootBytes) - rawDigest(header)
	return max(0, (distribution(deltas[:]).P50-hashes)/float64(nodes+streamRootBytes))
}

func calibratePlacement(c *hashCalibration) (placementCosts, error) {
	const trainingSpan, pairs = 128, 40
	load := workload{trainingSpan, trainingSpan}
	w := makeWindow(load, false)
	scratch := newWorkspace(load.leaves())
	keys := benchmarkKeys()
	store := make([]float64, 0, pairs)
	for sample := -10; sample < pairs; sample++ {
		var stats [2]runStats
		for i := range stats {
			variant := mode((i + sample + 10) % 2)
			result, err := runWindow(&w, variant, &keys, &scratch)
			if err != nil {
				return placementCosts{}, err
			}
			stats[variant] = result
		}
		if sample >= 0 {
			store = append(store, float64(stats[spliceSubtrees].verify+stats[spliceSubtrees].install-
				stats[batchUpdate].verify-stats[batchUpdate].install))
		}
	}
	baseBytes := trainingSpan * writeBytes
	extraBytes := rootBytes + (2*trainingSpan-1)*nodeBytes
	digestDelta := c.packetNS(baseBytes+extraBytes) - c.packetNS(baseBytes)
	return placementCosts{
		LeafNS: c.LeafNS, ParentNS: c.ParentNS,
		DigestNSPerByte:      max(0, (c.packetNS(1<<16)-c.packetNS(0))/(1<<16)),
		WorkerOtherNSPerByte: singleMemberPrice(c),
		StoreOtherNSPerByte:  max(0, (distribution(store).P50-float64(committees)*digestDelta-float64(clusteredAncestors())*c.ParentNS)/float64(committees*extraBytes)),
	}, nil
}

type adaptiveVariantReport struct {
	variantReport
	RawWindowNS   []time.Duration `json:"raw_window_ns"`
	WindowUS      quantiles       `json:"window_us"`
	PairedDeltaUS quantiles       `json:"paired_delta_vs_batch_us"`
	OldRootHashes int             `json:"storage_old_root_hashes"`
}

type adaptiveLayoutReport struct {
	Layout   string                `json:"layout"`
	Writes   int                   `json:"transfers"`
	Round    int                   `json:"round"`
	Batch    adaptiveVariantReport `json:"batch"`
	Splice   adaptiveVariantReport `json:"splice"`
	Greedy   adaptiveVariantReport `json:"greedy"`
	Adaptive adaptiveVariantReport `json:"adaptive"`
}

func measureAdaptive(w *window, iterations, warmups int, costs *placementCosts) ([4][]runStats, error) {
	var samples [4][]runStats
	reference := serialReference(w)
	keys := benchmarkKeys()
	scratch := newWorkspace(len(w.initial.credits.values))
	const variants = len(samples)
	for iteration := -warmups; iteration < iterations; iteration++ {
		// Rotate the first path and reverse direction after each full rotation.
		order := iteration + warmups
		for i := range variants {
			offset := i
			if order/variants%2 != 0 {
				offset = variants - 1 - i
			}
			variant := mode((order + offset) % variants)
			stats, err := runWindowWithPolicy(w, variant, &keys, &scratch, costs)
			if err != nil {
				return samples, err
			}
			if !scratch.next.equal(&reference) || stats.workerHashes+stats.storageHashes != stats.debitHashes {
				return samples, fmt.Errorf("mode %d: incorrect snapshot or hash partition", variant)
			}
			if iteration >= 0 {
				samples[variant] = append(samples[variant], stats)
			}
		}
	}
	return samples, nil
}

func runAdaptiveExperiment(iterations, warmups, rounds int) error {
	if rounds < 1 {
		return fmt.Errorf("rounds must be positive")
	}
	calibration := calibrateHash()
	costs, err := calibratePlacement(&calibration)
	if err != nil {
		return err
	}
	var reports []adaptiveLayoutReport
	for round := 1; round <= rounds; round++ {
		for _, load := range []workload{original, {64, 64}, {256, 256}, {1024, 1024}} {
			for _, scenario := range []struct {
				name           string
				localizedTasks int
			}{{"clustered", committees}, {"mixed", committees / 2}, {"scattered", 0}} {
				w := makeWindowLayout(load, scenario.localizedTasks)
				samples, err := measureAdaptive(&w, iterations, warmups, &costs)
				if err != nil {
					return fmt.Errorf("%s %d transfers: %w", scenario.name, load.transfersEach*committees, err)
				}
				var variants [4]adaptiveVariantReport
				base := make([]float64, iterations)
				for variant, series := range samples {
					raw := make([]time.Duration, iterations)
					windowUS, delta := make([]float64, iterations), make([]float64, iterations)
					for i, sample := range series {
						raw[i] = sample.elapsed
						windowUS[i] = float64(sample.elapsed) / float64(time.Microsecond)
						if variant == int(batchUpdate) {
							base[i] = windowUS[i]
						}
						delta[i] = windowUS[i] - base[i]
					}
					variants[variant] = adaptiveVariantReport{summarize(series), raw, distribution(windowUS), distribution(delta), series[0].oldRootHashes}
				}
				reports = append(reports, adaptiveLayoutReport{
					scenario.name, load.transfersEach * committees, round,
					variants[batchUpdate], variants[spliceSubtrees], variants[adaptiveUpdate], variants[adaptivePrefixUpdate],
				})
			}
		}
	}
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	return encoder.Encode(struct {
		Go          string                 `json:"go"`
		Platform    string                 `json:"platform"`
		GOMAXPROCS  int                    `json:"gomaxprocs"`
		Samples     int                    `json:"samples_per_round"`
		Warmups     int                    `json:"warmups_per_round"`
		Seed        int                    `json:"layout_seed"`
		TrialLimit  int                    `json:"subtree_trial_limit"`
		Calibration hashCalibration        `json:"hash_calibration"`
		Costs       placementCosts         `json:"placement_costs"`
		Layouts     []adaptiveLayoutReport `json:"layouts"`
	}{runtime.Version(), runtime.GOOS + "/" + runtime.GOARCH, runtime.GOMAXPROCS(0), iterations,
		warmups, layoutSeed, placementTrials, calibration, costs, reports})
}
