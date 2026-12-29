package main

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"hash"
	"os"
	"path/filepath"
	"slices"
	"time"

	"golang.org/x/crypto/sha3"
)

// The fixture ends at authenticated write values and snapshot paths. Each policy
// receives exactly the same inputs. Only the recipient tree changes placement.
type placementFixture struct {
	w                  window
	g                  dependencies
	ref                snapshot
	scratch            workspace
	base               [committees][]byte
	orderOld, orderNew hashes
	joins              []bool
}

func newPlacementFixture(w window) placementFixture {
	f := placementFixture{w: w, g: versionGraph(&w), ref: serialReference(&w), scratch: newWorkspace(len(w.initial.credits.values))}
	values := slices.Clone(w.initial.debits.values)
	for t, txs := range w.tasks {
		for _, tx := range txs {
			values[tx.payer]--
			credit := f.ref.credits.values[tx.recipient] // each recipient is unique in the configured workload
			r := &f.base[t]
			*r = binary.BigEndian.AppendUint16(*r, uint16(tx.payer))
			*r = binary.BigEndian.AppendUint16(*r, uint16(tx.recipient))
			*r = binary.BigEndian.AppendUint64(*r, values[tx.payer])
			*r = binary.BigEndian.AppendUint64(*r, credit)
			f.scratch.output.credits.put(tx.recipient, credit)
			proof := w.initial.credits.open(tx.recipient)
			if !proof.verify(tx.recipient, len(w.initial.credits.values), w.initial.credits.nodes[1], f.scratch.tasks[t].view) {
				panic("invalid fixed proof")
			}
		}
	}
	f.orderOld = make(hashes, len(w.initial.credits.nodes))
	f.orderNew = slices.Clone(w.initial.credits.nodes)
	// Every uncovered write supplies an old leaf hash. A selected root stops
	// the proof traversal earlier, including when it covers a single leaf.
	f.joins = slices.Clone(f.scratch.output.credits.touched)
	clear(f.joins[len(w.initial.credits.values):])
	return f
}

type placementTiming struct {
	RawNS            int64
	HashBaseNS       float64
	CommonFinalizeNS float64
}

func (t placementTiming) incrementalNS() float64 {
	return max(0, float64(t.RawNS)-t.CommonFinalizeNS)
}

type placementObservation struct {
	Layout, Policy                                                                string
	ReportBytes                                                                   [committees]int
	Depth, Pair, Boundaries, ExtraBytes, WorkerHashes, StoreHashes, OldRootHashes int
	PlanNS                                                                        int64
	Worker                                                                        [committees]placementTiming
	MaterialBytes                                                                 [committees]int
	Order, Store                                                                  placementTiming
	OrderReadyNS                                                                  float64
	CriticalWorkerNS, InstallReadyNS, TotalNS                                     float64
}

func materialHasher(scope digest, variant mode, task int, base []byte) hash.Hash {
	h := sha3.NewLegacyKeccak256()
	h.Write(scope[:])
	h.Write([]byte{byte(variant), byte(task)})
	h.Write(base)
	return h
}

// A result without node material still finalizes its already-absorbed prefix.
// Measure that common operation outside all stages, at this batch's prefix length.
func commonPlacementFinalize(span int) float64 {
	h := materialHasher(digest{}, batchUpdate, 0, make([]byte, span*writeBytes))
	const iterations = 100_000
	var samples [9]float64
	var dst digest
	h.Sum(dst[:0])
	for i := range samples {
		start := time.Now()
		for range iterations {
			h.Sum(dst[:0])
		}
		samples[i] = float64(time.Since(start).Nanoseconds()) / iterations
	}
	slices.Sort(samples[:])
	return samples[len(samples)/2]
}

// Incremental construction starts at authenticated writes. At fixed task
// boundaries the version traffic, propagation and base signatures are common
// to all cuts. Only tree work accumulates along the predecessor chains.
func (f *placementFixture) arrivals(cfg deployment, work [committees]float64, reports, material [committees]int) (treeArrivals, float64) {
	var finish [committees]float64
	var arrival treeArrivals
	var last float64
	for t := range finish {
		for _, pred := range f.g.pred[t] {
			finish[t] = max(finish[t], finish[pred])
		}
		finish[t] += work[t]
		last = max(last, finish[t])
		arrival.deliver(finish[t], reports[t], material[t]-reports[t], cfg.LinkBPS, storageRate(cfg))
	}
	return arrival, last
}

type constructionPrices struct {
	placementCosts
	OrderVisitNS, StorageVisitNS float64
	TrainingSpan                 int
}

func (f *placementFixture) price(cfg deployment, c *constructionPrices, total streamTree, cuts []boundaryLoad) float64 {
	var work [committees]float64
	var reports, material [committees]int
	var order, storage float64
	for t, x := range cuts {
		nodes := nodeBytes * (x.leaves + x.parents)
		reports[t] = rootBytes * x.roots
		material[t] = reports[t] + nodes
		work[t] = c.treeNS(x.leaves, x.parents) + float64(material[t])*(c.DigestNSPerByte+c.WorkerOtherNSPerByte)
		order += float64(reports[t]) * c.DigestNSPerByte
		storage += c.storeMaterialNS(material[t])
		total.leaves -= x.leaves
		total.parents -= x.parents
	}
	arrival, _ := f.arrivals(cfg, work, reports, material)
	merge := c.treeNS(total.leaves, total.parents)
	order += c.OrderVisitNS * float64(total.leaves+2*total.parents)
	storage += c.StorageVisitNS * float64(total.leaves+total.parents)
	return arrival.completion(order+merge+c.treeNS(0, total.parents), storage+merge)
}

func (f *placementFixture) adaptivePlan(cfg deployment, c *constructionPrices) plan {
	n := len(f.w.initial.credits.values)
	tree := make([]streamTree, 2*n)
	for t, txs := range f.w.tasks {
		for _, tx := range txs {
			tree[n+tx.recipient] = streamTree{owner: t + 1, leaves: 1}
		}
	}
	byTask := frontierChoices(tree, committees)
	loads, _ := selectTaskPrefixes(byTask, &c.placementCosts, rootBytes, nodeBytes, nil, func(cuts []boundaryLoad) float64 {
		return f.price(cfg, c, tree[1], cuts)
	})
	var p plan
	for t, load := range loads {
		b := &p.tasks[t]
		for _, a := range byTask[t][:load.roots] {
			b.roots = append(b.roots, a.root)
			walkSubtree(tree, a.root, func(pos int) { b.nodes = append(b.nodes, pos) })
		}
		slices.Sort(b.roots)
		slices.Sort(b.nodes)
	}
	return p
}

func (f *placementFixture) measure(cfg deployment, costs *constructionPrices, cal *hashCalibration, emptyFinalize float64, variant mode) (placementObservation, error) {
	var r placementObservation
	var p plan
	start := time.Now()
	switch variant {
	case adaptivePrefixUpdate:
		p = f.adaptivePlan(cfg, costs)
	case spliceSubtrees:
		p = planSubtrees(&f.w)
	}
	p.cut = make([]bool, len(f.joins))
	p.proof = f.joins
	for _, b := range p.tasks {
		for _, pos := range b.roots {
			p.cut[pos] = true
		}
	}
	// Record planning separately, during ordering and preparation.
	r.PlanNS = time.Since(start).Nanoseconds()
	old := &f.w.initial.credits
	leaves := len(old.values)
	installed := f.scratch.next.credits.nodes
	copy(installed, old.nodes)
	var bodies [committees][]byte
	var sums, packages [committees]digest
	var verifier, orderVerifier [committees]hash.Hash
	var work [committees]float64
	var workerLeaves int
	for t, boundary := range p.tasks {
		if len(boundary.roots) == 0 {
			continue
		}
		size := materialSize(&boundary, 0)
		base := f.base[t]
		h := materialHasher(f.w.scope, variant, t, base)
		verifier[t] = materialHasher(f.w.scope, variant, t, base)
		orderVerifier[t] = materialHasher(f.w.scope, variant, t, base)
		header := len(boundary.roots) * rootBytes
		r.ReportBytes[t] = header
		rootDigest := max(0, cal.packetNS(header+len(base))-cal.packetNS(len(base)))
		nodeDigest := cal.packetNS(size - header)
		r.Order.HashBaseNS += rootDigest
		r.Store.HashBaseNS += rootDigest + nodeDigest
		r.Order.CommonFinalizeNS += emptyFinalize
		r.Store.CommonFinalizeNS += emptyFinalize
		s := &f.scratch.tasks[t]
		begin := time.Now()
		clear(s.credits.touched)
		for _, tx := range f.w.tasks[t] {
			s.credits.put(tx.recipient, f.scratch.output.credits.values[tx.recipient])
		}
		body := make([]byte, 0, size)
		for _, pos := range boundary.roots {
			d, _ := s.credits.rebuild(pos, s.view, s.next)
			body = binary.BigEndian.AppendUint16(body, uint16(pos))
			body = append(body, s.view[pos][:]...)
			body = append(body, d[:]...)
		}
		for _, pos := range boundary.nodes {
			body = binary.BigEndian.AppendUint16(body, uint16(pos))
			body = append(body, s.next[pos][:]...)
		}
		packages[t] = packetDigest(f.w.scope, variant, t, body[header:])
		h.Write(body[:header])
		h.Sum(sums[t][:0])
		bodies[t] = body
		raw := time.Since(begin)
		n := leafCount(boundary.nodes, leaves)
		workerLeaves += n
		r.Worker[t] = placementTiming{RawNS: raw.Nanoseconds(), HashBaseNS: cal.treeNS(n, len(boundary.nodes)-n) + rootDigest + nodeDigest, CommonFinalizeNS: emptyFinalize}
		work[t] = r.Worker[t].incrementalNS()
		r.Boundaries += len(boundary.roots)
		r.MaterialBytes[t] = size
		r.ExtraBytes += size
		r.WorkerHashes += len(boundary.nodes)
	}
	arrival, critical := f.arrivals(cfg, work, r.ReportBytes, r.MaterialBytes)
	r.CriticalWorkerNS = critical
	r.OrderReadyNS, r.InstallReadyNS = arrival.order, arrival.storage
	output := &f.scratch.output

	// The ordering replica sees only the root records. Authenticate the
	// previous frontier, then combine its new roots and uncovered writes.
	begin := time.Now()
	for t, boundary := range p.tasks {
		if len(boundary.roots) == 0 {
			continue
		}
		report := bodies[t][:r.ReportBytes[t]]
		orderVerifier[t].Write(report)
		var got digest
		orderVerifier[t].Sum(got[:0])
		if got != sums[t] {
			return r, fmt.Errorf("root report digest mismatch")
		}
		for _, pos := range boundary.roots {
			if int(binary.BigEndian.Uint16(report)) != pos {
				return r, fmt.Errorf("unexpected root position")
			}
			f.orderOld[pos] = digest(report[2:34])
			f.orderNew[pos] = digest(report[34:rootBytes])
			report = report[rootBytes:]
		}
	}
	oldRoot, joins := p.oldMixedRoot(1, old.nodes, f.orderOld)
	orderHashes := p.composeMixed(1, &output.credits, f.orderNew)
	r.Order.RawNS = time.Since(begin).Nanoseconds()
	if oldRoot != old.nodes[1] || f.orderNew[1] != f.ref.credits.nodes[1] {
		return r, fmt.Errorf("ordering roots disagree with the parent or serial result")
	}
	r.OldRootHashes = joins
	newLeaves := cfg.Span*committees - workerLeaves
	r.Order.HashBaseNS += cal.treeNS(newLeaves, orderHashes-newLeaves+joins)

	// Storage verifies and installs the node material independently.
	begin = time.Now()
	for t, body := range bodies {
		if len(body) == 0 {
			continue
		}
		header := r.ReportBytes[t]
		verifier[t].Write(body[:header])
		var got digest
		verifier[t].Sum(got[:0])
		if got != sums[t] || packetDigest(f.w.scope, variant, t, body[header:]) != packages[t] {
			return r, fmt.Errorf("node material digest mismatch")
		}
		if err := output.installMaterial(&p.tasks[t], t, body); err != nil {
			return r, err
		}
		for _, pos := range p.tasks[t].roots {
			if output.oldRoots[pos] != old.nodes[pos] {
				return r, fmt.Errorf("wrong installed parent")
			}
		}
		for _, pos := range p.tasks[t].nodes {
			installed[pos] = output.newNodes[pos]
		}
	}
	r.StoreHashes = p.composeMixed(1, &output.credits, installed)
	r.Store.RawNS = time.Since(begin).Nanoseconds()
	r.Store.HashBaseNS += cal.treeNS(newLeaves, r.StoreHashes-newLeaves)
	if orderHashes != r.StoreHashes || joins != orderHashes-newLeaves {
		return r, fmt.Errorf("inconsistent merge frontier")
	}
	r.TotalNS = arrival.completion(r.Order.incrementalNS(), r.Store.incrementalNS())
	if !slices.Equal(installed, f.ref.credits.nodes) {
		return r, fmt.Errorf("recipient tree differs from serial reference")
	}
	return r, nil
}

// Calibrate the incremental kernels on a separate fixture. Complete transaction
// execution and input verification are outside the construction interval.
func calibrateConstruction(cfg deployment, cal *hashCalibration) (constructionPrices, error) {
	cfg.Span = max(1, cfg.Span/2)
	f := newPlacementFixture(simWindow(cfg.Span, committees, 1))
	c := constructionPrices{TrainingSpan: cfg.Span}
	c.LeafNS, c.ParentNS = cal.LeafNS, cal.ParentNS
	c.DigestNSPerByte = max(0, cal.packetNS(1<<16)-cal.packetNS(0)) / (1 << 16)
	common := commonPlacementFinalize(cfg.Span)
	other := func(t placementTiming) float64 {
		return max(0, float64(t.RawNS)-t.CommonFinalizeNS-t.HashBaseNS)
	}
	var orderVisit, storeVisit, workerBytes, storeOther []float64
	var installed, residual int
	for pair := -cfg.Warmups; pair < cfg.Samples; pair++ {
		for i := range 2 {
			variant := mode((pair + cfg.Warmups + i) % 2)
			r, err := f.measure(cfg, &c, cal, common, variant)
			if err != nil {
				return c, err
			}
			if pair < 0 {
				continue
			}
			if variant == batchUpdate {
				orderVisit = append(orderVisit, other(r.Order)/float64(r.OldRootHashes+r.StoreHashes))
				storeVisit = append(storeVisit, other(r.Store)/float64(r.StoreHashes))
				continue
			}
			for t, worker := range r.Worker {
				workerBytes = append(workerBytes, other(worker)/float64(r.MaterialBytes[t]))
			}
			storeOther = append(storeOther, other(r.Store))
			installed, residual = r.ExtraBytes, r.StoreHashes
		}
	}
	c.OrderVisitNS = distribution(orderVisit).P50
	c.StorageVisitNS = distribution(storeVisit).P50
	c.WorkerOtherNSPerByte = distribution(workerBytes).P50
	c.StoreOtherNSPerByte = max(0, distribution(storeOther).P50-float64(residual)*c.StorageVisitNS) / float64(installed)
	return c, nil
}

func runPlacementOnly(path, out string) error {
	var cfg deployment
	if err := readJSON(path, &cfg, true); err != nil {
		return err
	}
	if err := cfg.validate(); err != nil {
		return err
	}
	cal := calibrateHash()
	costs, err := calibrateConstruction(cfg, &cal)
	if err != nil {
		return err
	}
	emptyFinalize := commonPlacementFinalize(cfg.Span)
	var rows []placementObservation
	for _, layout := range cfg.Layouts {
		for _, d := range cfg.Depths {
			f := newPlacementFixture(simWindow(cfg.Span, layouts[layout], d))
			for pair := -cfg.Warmups; pair < cfg.Samples; pair++ {
				for i := range simModes {
					v := simModes[(pair+cfg.Warmups+i)%len(simModes)]
					row, err := f.measure(cfg, &costs, &cal, emptyFinalize, v)
					if err != nil {
						return err
					}
					if pair >= 0 {
						row.Layout = layout
						row.Policy = policyNames[v]
						row.Depth = d
						row.Pair = pair
						rows = append(rows, row)
					}
				}
			}
		}
	}
	data, err := json.Marshal(struct {
		Config           deployment
		Calibration      hashCalibration
		TimingVersion    int
		Pricing          constructionPrices
		CommonFinalizeNS float64
		Samples          []placementObservation
	}{cfg, cal, 4, costs, emptyFinalize, rows})
	if err != nil {
		return err
	}
	if err = os.Mkdir(out, 0755); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(out, "placement.json"), data, 0644)
}
