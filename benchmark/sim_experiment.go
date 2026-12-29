package main

import (
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
)

var layouts = map[string]int{"clustered": committees, "mixed": committees / 2, "scattered": 0}
var simModes = []mode{batchUpdate, spliceSubtrees, adaptivePrefixUpdate}
var policyNames = map[mode]string{batchUpdate: "storage", spliceSubtrees: "full", adaptivePrefixUpdate: "adaptive"}

func (c deployment) validate() error {
	if c.Span < 1 || c.Span > (1<<maxHeight)/fixtureWidth || c.Span&(c.Span-1) != 0 || c.Samples < 1 || c.Warmups < 0 ||
		c.StorageBPS < 0 || c.StorageBPS > 1_000_000_000_000 || c.LinkBPS < 1 || c.LinkBPS > 1_000_000_000_000 || c.PropagationNS < 0 || c.PropagationNS > 10_000_000_000 || len(c.Layouts) == 0 || len(c.Depths) == 0 {
		return fmt.Errorf("invalid distributed experiment configuration")
	}
	seenLayouts := map[string]bool{}
	for _, l := range c.Layouts {
		if _, ok := layouts[l]; !ok || seenLayouts[l] {
			return fmt.Errorf("invalid or duplicate layout %q", l)
		}
		seenLayouts[l] = true
	}
	seenDepths := map[int]bool{}
	for _, d := range c.Depths {
		if d < 1 || d > committees || seenDepths[d] {
			return fmt.Errorf("invalid or duplicate depth %d", d)
		}
		seenDepths[d] = true
	}
	return nil
}

type scenarioSummary struct {
	Layout, Policy                                                           string
	Depth, Transactions, Edges, Boundaries, LinkBytes                        int
	LastCertificateMS, MaterializedMS, PublishedMS, PairedDeltaFromStorageMS quantiles
}
type report struct {
	Configuration                               deployment
	PorosRecord, PorosZipSHA256, Go, Platform   string
	CommitteeCount, Members, Quorum, LayoutSeed int
	Calibration                                 hashCalibration
	PlanningCosts                               placementCosts
	Scenarios                                   []scenarioSummary
}

func readJSON(path string, dest any, strict bool) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	d := json.NewDecoder(f)
	if strict {
		d.DisallowUnknownFields()
	}
	if err = d.Decode(dest); err != nil {
		return err
	}
	if err = d.Decode(new(any)); err != io.EOF {
		return fmt.Errorf("unexpected content after JSON in %s", path)
	}
	return nil
}
func runDistributed(configPath, out string) error {
	var cfg deployment
	if err := readJSON(configPath, &cfg, true); err != nil {
		return err
	}
	if err := cfg.validate(); err != nil {
		return err
	}
	cal := calibrateHash()
	prices, err := calibratePlacement(&cal)
	if err != nil {
		return err
	}
	if _, err := os.Stat(out); err == nil {
		return fmt.Errorf("result directory exists: %s", out)
	} else if !os.IsNotExist(err) {
		return err
	}
	parent := filepath.Dir(out)
	if err := os.MkdirAll(parent, 0755); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(parent, ".distributed-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	trace, err := os.Create(filepath.Join(tmp, "windows.jsonl.gz"))
	if err != nil {
		return err
	}
	defer trace.Close()
	z := gzip.NewWriter(trace)
	encoder := json.NewEncoder(z)
	keys := makeSimKeys()
	rep := report{Configuration: cfg, PorosRecord: "https://zenodo.org/records/20570644", PorosZipSHA256: "cc070343ba5eb970d67cb5fae6c59a32290a3866f3b13623947e199ab4db1ee3", Go: runtime.Version(), Platform: runtime.GOOS + "/" + runtime.GOARCH, CommitteeCount: committees, Members: members, Quorum: quorum, LayoutSeed: layoutSeed, PlanningCosts: prices}
	var replicaFiles []*os.File
	for range storeReplicas {
		f, err := os.CreateTemp(tmp, "replica-")
		if err != nil {
			return err
		}
		replicaFiles = append(replicaFiles, f)
		defer f.Close()
	}
	scratch := newWorkspace(fixtureWidth * cfg.Span)
	replicaScratch := newWorkspace(fixtureWidth * cfg.Span)
	for _, layout := range cfg.Layouts {
		for _, depth := range cfg.Depths {
			w := simWindow(cfg.Span, layouts[layout], depth)
			type measurements struct {
				data                              scenarioSummary
				cert, installed, published, delta []float64
			}
			series := map[mode]*measurements{}
			for _, variant := range simModes {
				series[variant] = &measurements{}
			}
			for pair := -cfg.Warmups; pair < cfg.Samples; pair++ {
				elapsed := map[mode]float64{}
				for k := range simModes {
					variant := simModes[(k+pair+cfg.Warmups)%len(simModes)]
					s := distributedWindow{w: w, mode: variant, keys: &keys, cal: &cal, scratch: &scratch, replicaFiles: replicaFiles, replicaScratch: &replicaScratch}
					s.sample = simulationSample{Layout: layout, Policy: policyNames[variant], Depth: depth, Repetition: pair}
					if err := s.run(cfg, &prices); err != nil {
						return fmt.Errorf("%s depth %d %s pair %d: %w", layout, depth, policyNames[variant], pair, err)
					}
					if pair < 0 {
						continue
					}
					if err := encoder.Encode(s.sample); err != nil {
						return err
					}
					x := s.sample
					elapsed[variant] = float64(x.PublishedNS) / 1e6
					m := series[variant]
					m.data = scenarioSummary{Layout: layout, Depth: depth, Policy: x.Policy, Transactions: x.Transactions, Edges: x.Edges, Boundaries: x.Boundaries, LinkBytes: x.LinkBytes}
					m.cert = append(m.cert, float64(x.LastCertificateNS)/1e6)
					m.installed = append(m.installed, float64(x.MaterializedNS)/1e6)
					m.published = append(m.published, elapsed[variant])
				}
				if pair >= 0 {
					for _, variant := range simModes {
						m := series[variant]
						m.delta = append(m.delta, elapsed[variant]-elapsed[batchUpdate])
					}
				}
			}
			for _, variant := range simModes {
				m := series[variant]
				m.data.LastCertificateMS = distribution(m.cert)
				m.data.MaterializedMS = distribution(m.installed)
				m.data.PublishedMS = distribution(m.published)
				m.data.PairedDeltaFromStorageMS = distribution(m.delta)
				rep.Scenarios = append(rep.Scenarios, m.data)
			}
			fmt.Fprintf(os.Stderr, "completed %s depth %d\n", layout, depth)
		}
	}
	if err := z.Close(); err != nil {
		return err
	}
	if err := trace.Close(); err != nil {
		return err
	}
	for _, f := range replicaFiles {
		if err := f.Close(); err != nil {
			return err
		}
		if err := os.Remove(f.Name()); err != nil {
			return err
		}
	}
	rep.Calibration = cal
	data, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return err
	}
	if err = os.WriteFile(filepath.Join(tmp, "summary.json"), append(data, '\n'), 0644); err != nil {
		return err
	}
	return os.Rename(tmp, out)
}
