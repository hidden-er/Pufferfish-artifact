package main

import (
	"encoding/json"
	"fmt"
	"math/bits"
	"os"
)

// Enumerate profitable maximal single-writer subtrees under the planner's own
// frozen objective. Removing a non-profitable subtree cannot increase that
// objective: worker cost, transmitted material, and boundary counts are monotone.
type oracleCell struct {
	Layout                                                                        string
	Transactions, Depth, LinkMbps, Eligible, Positive, Subsets, Selected, Optimal int
	PlannedNS, OptimalNS, GapNS                                                   float64
	Exact                                                                         bool
}

func runPlacementOracle() error {
	prices, err := loadStreamPrices("")
	if err != nil {
		return err
	}
	var rows []oracleCell
	for _, span := range []int{16, 64, 256, 1024} {
		for _, layout := range []string{"clustered", "mixed", "scattered"} {
			for _, depth := range []int{1, 2, 3, 5, 10} {
				w := simWindow(span, layouts[layout], depth)
				graph := versionGraph(&w)
				all := planSubtrees(&w)
				var options []subtreeCandidate
				for task, part := range all.tasks {
					byRoot := map[int]subtreeCandidate{}
					for _, pos := range part.nodes {
						root := pos
						for root > 1 && all.owners[root/2] == all.owners[pos] {
							root /= 2
						}
						c := byRoot[root]
						c.root, c.task = root, task
						if pos >= len(all.owners)/2 {
							c.leaves++
						} else {
							c.parents++
						}
						byRoot[root] = c
					}
					for _, r := range part.roots {
						options = append(options, byRoot[r])
					}
				}
				for _, mbps := range []int{100, 1000, 10000} {
					cfg := deployment{LinkBPS: int64(mbps) * 1e6, PropagationNS: 20e6}
					score := dependencyScore(&graph, &w, &prices, cfg)
					var planner adaptivePlanner
					p := planner.planWithScore(&w, &prices, true, score)
					chosen := map[int]bool{}
					for _, t := range p.tasks {
						for _, r := range t.roots {
							chosen[r] = true
						}
					}
					var positive []subtreeCandidate
					proof := make([]bool, len(all.owners))
					var current placementWork
					for _, c := range options {
						if chosen[c.root] {
							current = current.with(c, proof, &prices)
							markProof(proof, c.root)
						}
						if prices.treeNS(c.leaves, c.parents) > prices.storeMaterialNS(c.bytes(&prices)) {
							positive = append(positive, c)
						}
					}
					cell := oracleCell{Layout: layout, Transactions: committees * span, Depth: depth, LinkMbps: mbps, Eligible: len(options), Positive: len(positive), Selected: len(chosen), PlannedNS: score(current)}
					if len(positive) <= 15 {
						cell.Exact = true
						cell.Subsets = 1 << len(positive)
						for mask := 1; mask < cell.Subsets; mask++ {
							clear(proof)
							var v placementWork
							for i, c := range positive {
								if mask&(1<<i) != 0 {
									v = v.with(c, proof, &prices)
									markProof(proof, c.root)
								}
							}
							if t := score(v); t < cell.OptimalNS {
								cell.OptimalNS = t
								cell.Optimal = bits.OnesCount(uint(mask))
							}
						}
						cell.GapNS = cell.PlannedNS - cell.OptimalNS
						if cell.GapNS < -.01 {
							return fmt.Errorf("chosen plan below exact search")
						}
					}
					rows = append(rows, cell)
				}
			}
		}
	}
	e := json.NewEncoder(os.Stdout)
	e.SetIndent("", "  ")
	return e.Encode(rows)
}
