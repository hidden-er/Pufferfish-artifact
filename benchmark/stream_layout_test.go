package main

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func layoutFixture(t *testing.T, n int) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "layout.csv")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < n; i++ {
		if _, err := fmt.Fprintf(f, "0,0,0,0x%040x,0x%040x,0,0,0,%d\n", i%37, 100+i%39, i+1); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestObservedIntervalKeepsRows(t *testing.T) {
	ratio := observedCrossPercent
	cfg := loadConfig{Pattern: "history", Offset: 8, Total: 128, HistorySpan: 128, SharedRanges: true, CrossPercent: &ratio}
	in, err := readLoadInput(layoutFixture(t, 136), cfg)
	if err != nil {
		t.Fatal(err)
	}
	for i, tx := range in.tx {
		if in.sourceRows[i] != i+cfg.Offset || tx.amount.Int64() != int64(1+cfg.Offset+i) {
			t.Fatal("observed interval was resampled")
		}
		for _, k := range []int{tx.from, tx.to} {
			if in.owners[k] != foliumOwner(in, k, committees) {
				t.Fatal("different reference ranges")
			}
		}
	}
}

func TestPairedLayoutPreservesDependencies(t *testing.T) {
	const batch = 10_000
	path := layoutFixture(t, 2*batch)
	cfg := loadConfig{Batch: batch, Total: 2 * batch, HistorySpan: 2 * batch, AccountPairs: 128, SharedRanges: true}
	var reference *loadInput
	for _, pattern := range []string{"spread-prefix", "two-prefix"} {
		cfg.Pattern = pattern
		for _, ratio := range []int{0, 25, 50, 75, 100} {
			cfg.CrossPercent = &ratio
			in, err := readLoadInput(path, cfg)
			if err != nil {
				t.Fatal(err)
			}
			if reference == nil {
				reference = in
			}
			if !reflect.DeepEqual(reference.tx, in.tx) || !reflect.DeepEqual(reference.sourceRows, in.sourceRows) || in.expected != reference.expected {
				t.Fatal("changing layout changed the dependency graph, inputs or serial result")
			}
			for _, n := range []int{4, 8, 16, 32} {
				updates := make([]int, n)
				for first := 0; first < cfg.Total; first += batch {
					cross := 0
					for _, tx := range in.tx[first : first+batch] {
						a, b := foliumOwner(in, tx.from, n), foliumOwner(in, tx.to, n)
						updates[a]++
						updates[b]++
						cross += boolInt(a != b)
					}
					if 100*cross != ratio*batch {
						t.Fatalf("%s m=%d got %d cross-shard transfers at %d%%", pattern, n, cross, ratio)
					}
				}
				for g, got := range updates {
					want := 2 * cfg.Total / n
					if pattern == "two-prefix" {
						want = 0
						if g == 0 || g == n/2 {
							want = cfg.Total
						}
					}
					if got != want {
						t.Fatalf("%s m=%d ratio=%d follower=%d got %d updates, want %d", pattern, n, ratio, g, got, want)
					}
				}
			}
		}
	}
}

func TestFixedRangesMergeAt32(t *testing.T) {
	if committees < 32 {
		t.Skip("requires a 32-committee build")
	}
	path := layoutFixture(t, 256)
	ratio := 100
	cfg := loadConfig{Batch: 32, Total: 256, HistorySpan: 256, AccountPairs: 128, SharedRanges: true, CrossPercent: &ratio, Causal: true, FoliumFollowers: 32}
	for _, pattern := range []string{"spread-prefix", "two-prefix"} {
		cfg.Pattern = pattern
		in, err := readLoadInput(path, cfg)
		if err != nil {
			t.Fatal(err)
		}
		in.rangePlan = fixedFoliumRanges(in, 32)
		for b := 0; b < 256; b++ {
			if in.rangePlan.owner(b) != b/8 {
				t.Fatal("fixed boundaries differ from the reference mapping")
			}
		}
		// The physical adapter compares every merge with an independent full MPT.
		if _, err = samplePhysicalFolium(in, cfg, 32, foliumInputID(in)); err != nil {
			t.Fatal(err)
		}
	}
}

func TestMinimaxFollowerRanges(t *testing.T) {
	// Crossing the mean at the second bucket would put the first two
	// together and waste a follower. The unavoidable lower bound is 11.
	hist := [256]int{0: 9, 1: 11, 128: 11, 129: 9}
	for followers, optimum := range map[int]int{1: 40, 2: 20, 3: 20, 4: 11, 16: 11} {
		p := foliumRangePlan{Cuts: minimaxCuts(hist, followers)}
		load := make([]int, followers)
		busiest := 0
		for b, count := range hist {
			g := p.owner(b)
			load[g] += count
			busiest = max(busiest, load[g])
		}
		if len(p.Cuts) != followers-1 || busiest != optimum {
			t.Fatalf("cuts %v give loads %v, want peak %d", p.Cuts, load, optimum)
		}
		for i, b := range p.Cuts {
			if b < 1 || b > 255 || i > 0 && b <= p.Cuts[i-1] {
				t.Fatalf("invalid contiguous ranges: %v", p.Cuts)
			}
		}
	}
}
