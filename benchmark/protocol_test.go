package main

import (
	"encoding/hex"
	"testing"
)

func TestProtocolKeccak256(t *testing.T) {
	for _, v := range []struct{ input, expected string }{
		{"", "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"},
		{"abc", "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"},
	} {
		h := keccak256([]byte(v.input))
		if hex.EncodeToString(h[:]) != v.expected {
			t.Fatalf("Keccak-256(%q) = %x, expected %s", v.input, h, v.expected)
		}
	}
	if len(digest{}) != 32 || rootBytes != 66 || nodeBytes != 34 {
		t.Fatal("protocol digest or wire length changed")
	}
	scope := keccak256([]byte("scope"))
	data := []byte("material")
	message := append(scope[:], byte(spliceSubtrees), 3)
	if packetDigest(scope, spliceSubtrees, 3, data) != keccak256(append(message, data...)) {
		t.Fatal("streaming and single-call packet digests differ")
	}
}

func TestWindowMatchesSerialReference(t *testing.T) {
	for _, load := range []workload{original, {64, 64}, {1024, 1024}} {
		if _, err := measure(load, 2, 0); err != nil {
			t.Fatalf("%+v: %v", load, err)
		}
	}
}

func TestSpliceRejectsCorruptedMaterial(t *testing.T) {
	w := makeWindow(original, false)
	p := planSubtrees(&w)
	keys := benchmarkKeys()
	outputs := newCollected(original.leaves())
	scratch := newTaskScratch(original.leaves())
	result := executeTask(&w, 0, spliceSubtrees, &p.tasks[0], &keys[0], &scratch)
	if err := outputs.verifyPacket(&w, 0, spliceSubtrees, &p.tasks[0], &keys[0], result.packet); err != nil {
		t.Fatal(err)
	}
	result.packet[len(result.packet)-1] ^= 1
	if err := outputs.verifyPacket(&w, 0, spliceSubtrees, &p.tasks[0], &keys[0], result.packet); err == nil {
		t.Fatal("accepted corrupted node material")
	}
}

// Interleave the scattered tail exactly. In a small committee population
// a random shuffle can produce additional single-owner subtrees.
func mixedTestWindow(load workload, localized int) window {
	w := makeWindow(load, false)
	for t := localized; t < committees; t++ {
		for i := range w.tasks[t] {
			w.tasks[t][i].recipient = localized*load.subtreeLeaves + i*(committees-localized) + t - localized
		}
	}
	return w
}

func mixedTestCosts() placementCosts {
	costs := placementCosts{LeafNS: 60, ParentNS: 70, DigestNSPerByte: 0.4,
		WorkerOtherNSPerByte: 2, StoreOtherNSPerByte: 0.2}
	// The mixed layout has only two clustered tasks on four committees.
	// Give their joint prefix positive savings, while keeping individual
	// roots and scattered leaf reports uneconomic in this synthetic fixture.
	if committees == 4 {
		costs.WorkerOtherNSPerByte = 0.1
	}
	return costs
}

func TestAdaptiveMixedPlacement(t *testing.T) {
	w := mixedTestWindow(workload{64, 64}, committees/2)
	costs := mixedTestCosts()
	samples, err := measureAdaptive(&w, 1, 0, &costs)
	if err != nil {
		t.Fatal(err)
	}
	greedy := samples[adaptiveUpdate][0]
	adaptive := samples[adaptivePrefixUpdate][0]
	// The fallback may choose all roots at large committee counts. The
	// grouped prefix must still improve on both extreme assignments.
	if (greedy.boundaries != 0 && greedy.boundaries != samples[spliceSubtrees][0].boundaries) || adaptive.boundaries != committees/2 ||
		adaptive.workerHashes == 0 || adaptive.storageHashes == 0 {
		t.Fatalf("expected a mixed placement after evaluating parallel candidates, got greedy=%d adaptive=%d worker=%d store=%d",
			greedy.boundaries, adaptive.boundaries, adaptive.workerHashes, adaptive.storageHashes)
	}
}

func TestAdaptivePlannerReusesWorkspaceAcrossLayouts(t *testing.T) {
	load := workload{64, 64}
	costs := mixedTestCosts()
	keys, scratch := benchmarkKeys(), newWorkspace(load.leaves())
	for _, localized := range []int{committees, 0, committees / 2, committees} {
		w := mixedTestWindow(load, localized)
		stats, err := runWindowWithPolicy(&w, adaptivePrefixUpdate, &keys, &scratch, &costs)
		if err != nil {
			t.Fatal(err)
		}
		reference := serialReference(&w)
		if stats.boundaries != localized || !scratch.next.equal(&reference) {
			t.Fatalf("%d localized tasks, got %d certified roots or a stale snapshot", localized, stats.boundaries)
		}
	}
}
