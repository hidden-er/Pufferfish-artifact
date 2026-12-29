package main

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"
)

// Predict previously measured proposals using the unchanged per-stage CPU table.
// The slot observations supply section sizes and network settings, never service times.
func runSlotBridge(path string) error {
	var observed struct {
		Config       deployment
		SectionBytes []int
		Pairs        []struct {
			Separate []slotMeasurement
			Joint    slotMeasurement
		}
	}
	if err := readJSON(path, &observed, false); err != nil {
		return err
	}
	if len(observed.SectionBytes) != 3 || len(observed.Pairs) == 0 {
		return fmt.Errorf("need three sections and measured slots")
	}
	var table loadModel
	if err := readJSON("comparison/load/service.json", &table, false); err != nil {
		return err
	}
	keys := makeSimKeys()
	type comparison struct{ ObservedMedianMS, ModelMS, RelativeErrorPercent float64 }
	output := map[string]comparison{}
	var separate float64
	for idx, label := range []string{"input", "updates", "root", "joint", "three_separate"} {
		q := []float64{}
		for _, p := range observed.Pairs {
			ns := p.Joint.NS
			if idx < 3 {
				ns = p.Separate[idx].NS
			}
			if idx == 4 {
				ns = p.Separate[0].NS + p.Separate[1].NS + p.Separate[2].NS
			}
			q = append(q, float64(ns)/1e6)
		}
		slices.Sort(q)
		obs := (q[(len(q)-1)/2] + q[len(q)/2]) / 2
		pred := separate
		if idx != 4 {
			s := loadSim{keys: &keys, cfg: loadConfig{Cost: "p50", CPUFactor: 1}, service: table["Porygon"]}
			r := loadResources{cpuFree: map[int]int64{}, cpuNS: map[int]int64{}, linkNS: map[int]int64{}}
			s.net = networkFor(observed.Config)
			s.net.resources = &r
			stages := []string{"verify_slot_contents_order_input", "verify_slot_contents_confirm_update_list", "replica_verify_checkpoint"}
			size, verify := 0, int64(0)
			for j, n := range observed.SectionBytes {
				if idx == 3 || idx == j {
					size += 5 + n
					verify += s.cost(stages[j], 1)
				}
			}
			s.pbft(digest{}, size, verify, 0, nil, func() {}, func() { pred = float64(s.net.now) / 1e6 })
			s.net.drain()
			if idx < 3 {
				separate += pred
			}
		}
		output[label] = comparison{obs, pred, 100 * (pred/obs - 1)}
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(output)
}
