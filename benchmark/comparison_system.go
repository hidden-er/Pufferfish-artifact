package main

import (
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

var txIDHashNS float64

type phaseTrace struct {
	Name     string
	NS       int64
	CPU      []cpuSample
	Messages []messageSample
}
type systemRow struct {
	Layout, Protocol   string
	Pair, Transactions int
	Parent             *[2]digest `json:",omitempty"`
	Root               [2]digest
	TotalNS            int64
	Phases             []phaseTrace
}

func (r *systemRow) phase(name string, n *simNetwork, end int64) {
	r.Phases = append(r.Phases, phaseTrace{name, end, n.cpu, n.messages})
	r.TotalNS += end
}
func networkFor(cfg deployment) simNetwork {
	return simNetwork{cpuFree: map[int]int64{}, bps: cfg.LinkBPS, storageBPS: cfg.StorageBPS, propagation: cfg.PropagationNS, free: map[int]int64{}}
}
func encodeInputs(w *window) []byte {
	var b []byte
	for t, txs := range w.tasks {
		for i, tx := range txs {
			b = append(b, txRecord(ownerEntry{task: t, offset: i, tx: tx})...)
		}
	}
	return b
}

// All system adapters use the same four-validator, healthy-view ordering service.
// Slot contents and placement in the protocol are specific to each adapter.
func agreement(s *distributedWindow, cfg deployment, body []byte, validate func() error, extraBase float64) (phaseTrace, error) {
	a := distributedWindow{keys: s.keys, cal: s.cal, localQC: true, net: networkFor(cfg)}
	for i := range a.publication.order {
		a.publication.order[i].prepares = map[int][]byte{}
		a.publication.order[i].commits = map[int][]byte{}
	}
	a.publication.slot.bundle = body
	base := s.cal.packetNS(len(body))
	begin := time.Now()
	a.publication.slot.id = packetDigest(s.w.scope, s.mode, 0, body)
	a.checkEvidence = func(pid int, next func()) {
		start := time.Now()
		if validate != nil {
			if err := validate(); err != nil {
				a.err = err
				return
			}
		}
		if packetDigest(s.w.scope, s.mode, 0, body) != a.publication.slot.id {
			a.err = fmt.Errorf("invalid slot payload")
			return
		}
		a.net.work(pid, "verify_slot_contents", time.Since(start), base+extraBase, next)
	}
	a.net.work(orderPID, "propose_contents", time.Since(begin), base, func() { a.checkReplica(orderPID, a.proposeSlot) })
	a.net.drain()
	if a.err != nil {
		return phaseTrace{}, a.err
	}
	if a.sample.ConfirmedNS <= 0 {
		return phaseTrace{}, fmt.Errorf("slot incomplete")
	}
	return phaseTrace{"", a.sample.ConfirmedNS, a.net.cpu, a.net.messages}, nil
}

// The comparison begins with one batch available at ingress. Stateless systems
// use the same availability witness service; Folium dispatches from its proposer.
func witnessed(s *distributedWindow, cfg deployment, body []byte) (phaseTrace, []byte, error) {
	n := networkFor(cfg)
	var cert [committees]simCertificate
	var header [committees]digest
	var counts [committees]int
	done := 0
	var end int64
	var failure error
	width := len(body) / committees
	base := s.cal.packetNS(width)
	for task := range committees {
		data := body[task*width : (task+1)*width]
		for m := range members {
			pid := task*members + m
			n.send("AvailabilityBatch", storagePID, pid, task, len(data), func() {
				begin := time.Now()
				h := packetDigest(s.w.scope, batchUpdate, task, data)
				sig := ed25519.Sign(s.keys[pid], h[:])
				n.work(pid, "witness", time.Since(begin), base, func() {
					n.send("Witness", pid, orderPID, task, 97, func() {
						begin := time.Now()
						if !ed25519.Verify(ed25519.PublicKey(s.keys[pid][32:]), h[:], sig) {
							failure = fmt.Errorf("invalid witness")
							return
						}
						n.work(orderPID, "verify_witness", time.Since(begin), 0, func() {
							c := counts[task]
							if c >= quorum {
								return
							}
							if c > 0 && header[task] != h {
								failure = fmt.Errorf("witness disagreement")
								return
							}
							header[task] = h
							counts[task]++
							cert[task].ids[c] = pid
							cert[task].packet = append(cert[task].packet, sig...)
							if c+1 == quorum {
								done++
								if done == committees {
									end = n.now
								}
							}
						})
					})
				})
			})
		}
	}
	n.drain()
	var proof []byte
	for t, c := range cert {
		proof = append(proof, header[t][:]...)
		for _, pid := range c.ids {
			proof = append(proof, byte(pid))
		}
		proof = append(proof, c.packet...)
	}
	if done != committees && failure == nil {
		failure = fmt.Errorf("incomplete availability proof")
	}
	return phaseTrace{"availability", end, n.cpu, n.messages}, proof, failure
}
func verifyWitnesses(blob []byte, keys *simKeys) error {
	for t := range committees {
		size := 32 + quorum + signatureBytes
		if len(blob) < size {
			return fmt.Errorf("short witness proof")
		}
		h, ids, sigs := blob[:32], blob[32:32+quorum], blob[32+quorum:size]
		var seen [members]bool
		for i, b := range ids {
			pid := int(b)
			if pid/members != t || seen[pid%members] || !ed25519.Verify(ed25519.PublicKey(keys[pid][32:]), h, sigs[i*64:(i+1)*64]) {
				return fmt.Errorf("incorrect witness quorum")
			}
			seen[pid%members] = true
		}
		blob = blob[size:]
	}
	if len(blob) > 0 {
		return fmt.Errorf("extra witness bytes")
	}
	return nil
}
func (o *ownerRun) evidence() []byte {
	var b []byte
	for _, v := range o.outputs {
		b = binary.BigEndian.AppendUint32(b, uint32(len(v.body)))
		b = append(b, v.body...)
		count := 1
		if !o.folium {
			count = quorum
		}
		for i := 0; i < count; i++ {
			b = append(b, byte(v.ids[i]))
			b = append(b, v.signatures[i]...)
		}
	}
	if !o.folium {
		for t := range committees {
			b = append(b, o.stored[t].packet[signatureBytes:]...)
		}
	}
	return b
}

// Replay the recovery body and compare all account roots before a receipt or
// validator vote. Each owner attests its own boundary in the agreed input scope.
func (o *ownerRun) validateEvidence(data []byte, recoverState bool, recovered *snapshot) (float64, error) {
	root := o.publication.slot.roots
	ch := [2]changes{newChanges(len(o.w.initial.debits.values)), newChanges(len(o.w.initial.credits.values))}
	var base float64
	var front [2 * fixtureWidth]digest
	copy(front[fixtureWidth:], o.w.initial.debits.nodes[fixtureWidth:2*fixtureWidth])
	var matched [][]byte
	if o.folium {
		matched = make([][]byte, committees*o.cfg.Span)
	}
	for g := range o.outputs {
		if len(data) < 4 {
			return 0, fmt.Errorf("missing owner result")
		}
		n := int(binary.BigEndian.Uint32(data))
		data = data[4:]
		if n < 64 || len(data) < n {
			return 0, fmt.Errorf("incorrect owner result size")
		}
		body := data[:n]
		data = data[n:]
		h := packetDigest(o.w.scope, batchUpdate, g, body)
		base += o.cal.PacketNSByMaterial[n]
		count := 1
		if !o.folium {
			count = quorum
		}
		seen := map[int]bool{}
		for range count {
			if len(data) < 65 {
				return 0, fmt.Errorf("short owner signature")
			}
			pid := int(data[0])
			if pid < ownerPID(g) || pid >= ownerPID(g)+members || seen[pid] || !ed25519.Verify(ed25519.PublicKey(o.keys[pid][32:]), h[:], data[1:65]) {
				return 0, fmt.Errorf("invalid owner certificate")
			}
			seen[pid] = true
			data = data[65:]
		}
		tree, pos := o.treeFor(g)
		old, newRoot := digest(body[:32]), digest(body[32:64])
		if g == receiverGroup {
			if newRoot != root[1] {
				return 0, fmt.Errorf("wrong recipient commitment")
			}
		} else {
			front[pos] = newRoot
		}
		body = body[64:]
		if o.folium {
			for _, e := range o.batches[g] {
				if len(body) < 40 {
					return 0, fmt.Errorf("short local output")
				}
				idx := e.task*o.cfg.Span + e.offset
				if g != receiverGroup {
					matched[idx] = body[:32]
					ch[0].put(e.tx.payer, binary.BigEndian.Uint64(body[32:]))
				} else {
					if !bytes.Equal(matched[idx], body[:32]) {
						return 0, fmt.Errorf("unmatched subtransactions")
					}
					ch[1].put(e.tx.recipient, binary.BigEndian.Uint64(body[32:]))
				}
				body = body[40:]
			}
		}
		for p := pos; p > 1; p /= 2 {
			if len(body) < 32 {
				return 0, fmt.Errorf("short boundary path")
			}
			d := digest(body[:32])
			body = body[32:]
			if p%2 == 0 {
				old = parentHash(old, d)
			} else {
				old = parentHash(d, old)
			}
			base += o.cal.ParentNS
		}
		if len(body) != 0 || old != tree.nodes[1] {
			return 0, fmt.Errorf("wrong old boundary")
		}
	}
	for p := fixtureWidth - 1; p >= 1; p-- {
		front[p] = parentHash(front[2*p], front[2*p+1])
	}
	if front[1] != root[0] {
		return 0, fmt.Errorf("wrong payer commitment")
	}
	base += (fixtureWidth - 1) * o.cal.ParentNS
	if !o.folium {
		for _, batch := range o.w.tasks {
			for _, tx := range batch {
				if len(data) < writeBytes || int(binary.BigEndian.Uint16(data)) != tx.payer || int(binary.BigEndian.Uint16(data[2:])) != tx.recipient {
					return 0, fmt.Errorf("wrong KV record")
				}
				ch[0].put(tx.payer, binary.BigEndian.Uint64(data[4:]))
				ch[1].put(tx.recipient, binary.BigEndian.Uint64(data[12:]))
				data = data[writeBytes:]
			}
		}
	}
	if len(data) != 0 {
		return 0, fmt.Errorf("unexpected recovery bytes")
	}
	if !recoverState {
		return base, nil
	}
	for i, tree := range []*tree{&o.w.initial.debits, &o.w.initial.credits} {
		var next hashes
		if recovered == nil {
			next = make(hashes, len(tree.nodes))
		} else {
			target := &recovered.debits
			if i == 1 {
				target = &recovered.credits
			}
			target.copyFrom(tree)
			for key := range tree.values {
				if ch[i].touched[len(tree.values)+key] {
					target.values[key] = ch[i].values[key]
				}
			}
			next = target.nodes
		}
		d, n := ch[i].rebuild(1, tree.nodes, next)
		if d != root[i] {
			return 0, fmt.Errorf("cannot recover state")
		}
		leaves := committees * o.cfg.Span
		base += o.cal.treeNS(leaves, n-leaves)
	}
	return base, nil
}
func (o *ownerRun) publish() error {
	s := o.distributedWindow
	s.net = networkFor(o.cfg)
	s.externalCheckpoint = true
	s.externalMeta = encodeInputs(&s.w)
	pub := &s.publication
	pub.receipts = map[int]bool{}
	for i := range pub.order {
		pub.order[i].prepares = map[int][]byte{}
		pub.order[i].commits = map[int][]byte{}
	}
	begin := time.Now()
	pub.slot.roots = o.roots
	pub.slot.bundle = o.evidence()

	payload := append([]byte(nil), o.roots[0][:]...)
	payload = append(payload, o.roots[1][:]...)
	payload = append(payload, pub.slot.bundle...)
	pub.slot.id = packetDigest(s.w.scope, s.mode, 0, payload)
	elapsed := time.Since(begin)
	base := s.cal.packetNS(len(payload))
	s.checkEvidence = func(pid int, next func()) {
		begin := time.Now()

		extra, err := o.validateEvidence(pub.slot.bundle, pid >= storagePID && pid < orderPID, nil)
		if err != nil {
			s.err = err
			return
		}
		if packetDigest(s.w.scope, s.mode, 0, payload) != pub.slot.id {
			s.err = fmt.Errorf("bad checkpoint digest")
			return
		}
		s.net.work(pid, "replica_verify_checkpoint", time.Since(begin), base+extra, next)
	}
	s.net.work(orderPID, "make_checkpoint", elapsed, base, func() {
		// Coordinator already assembled the candidate; persisting overlaps the slot.
		for g := range storeReplicas {
			pid := storagePID + g
			s.net.send("Replicate", orderPID, pid, 0, len(pub.slot.bundle)+96, func() { s.checkReplica(pid, func() { s.persist(pid) }) })
		}
		s.proposeSlot()
	})
	s.net.drain()
	if s.err != nil {
		return s.err
	}
	if s.sample.PublishedNS <= 0 {
		return fmt.Errorf("missing publication")
	}
	return nil
}
func runSystemRow(s *distributedWindow, cfg deployment, costs *placementCosts, name string, recovered *snapshot) (systemRow, error) {
	if name == "Folium" && s.nativeBlock != nil {
		return runFoliumFixture(s, cfg, recovered)
	}
	row := systemRow{Protocol: name, Transactions: committees * cfg.Span}
	input := encodeInputs(&s.w)
	add := func(p phaseTrace) { row.TotalNS += p.NS; row.Phases = append(row.Phases, p) }
	if name != "Folium" {
		p, proof, err := witnessed(s, cfg, input)
		if err != nil {
			return row, err
		}
		add(p)
		slot, err := agreement(s, cfg, proof, func() error { return verifyWitnesses(proof, s.keys) }, 0)
		if err != nil {
			return row, err
		}
		slot.Name = "order_input"
		add(slot)
		// Members already possess their witnessed batch; deliver the confirmed order.
		n := networkFor(cfg)
		var end int64
		for pid := range storagePID {
			n.send("OrderedBatch", orderPID, pid, pid/members, 32+orderQuorum*ed25519.SignatureSize, func() { end = max(end, n.now) })
		}
		n.drain()
		row.phase("dispatch_order", &n, end)
	}
	if name == "ours" {
		s.mode = adaptivePrefixUpdate
		if err := s.run(cfg, costs); err != nil {
			return row, err
		}
		row.phase("execute_to_publication", &s.net, s.sample.PublishedNS)
		row.Root = [2]digest{s.scratch.next.debits.nodes[1], s.scratch.next.credits.nodes[1]}
		if recovered != nil {
			recovered.debits.copyFrom(&s.scratch.next.debits)
			recovered.credits.copyFrom(&s.scratch.next.credits)
		}
		return row, nil
	}
	o := ownerRun{distributedWindow: s, cfg: cfg, folium: name == "Folium"}
	if !o.folium {
		s.mode = batchUpdate
		s.collectKV = true
		s.prefetchOwner = o.prefetch
		if err := s.run(cfg, costs); err != nil {
			return row, err
		}
		row.phase("execute_return_kv", &s.net, max(s.sample.MaterializedNS, o.prefetchedNS))
	}
	begin := time.Now()
	if err := o.route(); err != nil {
		return row, err
	}
	prep := time.Since(begin)
	var base float64
	if !o.folium {
		for t := range committees {
			base += s.cal.packetNS(len(s.stored[t].packet) - signatureBytes)
		}
	}
	n := networkFor(cfg)
	n.work(orderPID, "route_or_split", prep, base, func() {})
	n.drain()
	row.phase("route_or_split", &n, n.now)
	if !o.folium {
		var list []byte
		for t := range committees {
			c := s.stored[t]
			list = append(list, c.packet...)
			for _, pid := range c.ids {
				list = append(list, byte(pid))
			}
		}
		slot, err := agreement(s, cfg, list, func() error {
			for t := range committees {
				if err := s.stored[t].verify(&s.w, t, batchUpdate, s.keys); err != nil {
					return err
				}
			}
			return nil
		}, base)
		if err != nil {
			return row, err
		}
		slot.Name = "confirm_update_list"
		add(slot)
	}
	s.net = networkFor(cfg)
	s.sample.MaterializedNS = 0
	o.dispatch()
	s.net.drain()
	if s.err != nil {
		return row, s.err
	}
	if s.sample.MaterializedNS <= 0 {
		return row, fmt.Errorf("missing owner roots")
	}
	row.phase("owner_processing_and_coordination", &s.net, s.sample.MaterializedNS)
	ref := serialReference(&s.w)
	if o.roots != [2]digest{ref.debits.nodes[1], ref.credits.nodes[1]} {
		return row, fmt.Errorf("incorrect baseline state")
	}
	if err := o.publish(); err != nil {
		return row, err
	}
	row.phase("confirm_persist_publish", &s.net, s.sample.PublishedNS)
	row.Root = o.roots
	if recovered != nil {
		// Materialize from the exact verified publication bytes outside the timed path.
		if _, err := o.validateEvidence(o.publication.slot.bundle, true, recovered); err != nil {
			return row, err
		}
	}
	return row, nil
}

func runProtocolComparison(path, out string, chained bool) error {
	var cfg deployment
	if err := readJSON(path, &cfg, true); err != nil {
		return err
	}
	if err := cfg.validate(); err != nil {
		return err
	}
	if len(cfg.Depths) != 1 || cfg.Depths[0] != 1 {
		return fmt.Errorf("this paired workload requires conflict-free transfers (depth 1)")
	}
	if chained && cfg.Samples > 100 {
		return fmt.Errorf("each payer starts with 100 units and spends one per window")
	}

	if _, err := os.Stat(out); err == nil {
		return fmt.Errorf("results already exist: %s", out)
	} else if !os.IsNotExist(err) {
		return err
	}
	tmp, err := os.MkdirTemp(filepath.Dir(out), ".comparison-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	f, err := os.Create(filepath.Join(tmp, "windows.jsonl.gz"))
	if err != nil {
		return err
	}
	defer f.Close()
	z := gzip.NewWriter(f)
	enc := json.NewEncoder(z)
	var logs []*os.File
	for range storeReplicas {
		file, err := os.CreateTemp(tmp, "archive-")
		if err != nil {
			return err
		}
		defer file.Close()
		logs = append(logs, file)
	}
	cal := calibrateHash()
	costs, err := calibratePlacement(&cal)
	if err != nil {
		return err
	}
	var sampleID [9]byte
	txIDHashNS = benchmarkHashCall(func() digest { return keccak256(sampleID[:]) }, 50000)
	keys := makeSimKeys()
	scratch, other := newWorkspace(fixtureWidth*cfg.Span), newWorkspace(fixtureWidth*cfg.Span)
	protocols := []string{"ours", "Porygon", "Folium"}
	type summary struct {
		Layout, Protocol string
		TotalMS          quantiles
		PhasesMS         map[string]quantiles
	}
	groups := []summary{}
	for _, layout := range cfg.Layouts {
		w := simWindow(cfg.Span, layouts[layout], 1)
		parents := map[string]*snapshot{}
		times := map[string][]float64{}
		phases := map[string]map[string][]float64{}
		var chainedTrace *foliumTrace
		if chained {
			chainedTrace, err = fixtureFolium(w, cfg, cfg.Samples)
			if err != nil {
				return err
			}
		}
		for _, name := range protocols {
			phases[name] = map[string][]float64{}
		}
		for pair := -cfg.Warmups; pair < cfg.Samples; pair++ {
			var root [2]digest
			for i := range protocols {
				name := protocols[(pair+cfg.Warmups+i)%len(protocols)]
				s := distributedWindow{systemTimeline: true, w: w, keys: &keys, cal: &cal, replicaFiles: logs, scratch: &scratch, replicaScratch: &other}
				var next *snapshot
				if chained && pair >= 0 {
					if parent := parents[name]; parent != nil {
						s.w.initial = parent
					}
					// Per-window ingress identifier exists before execution, including for Folium.
					id := binary.BigEndian.AppendUint64(nil, uint64(pair))
					s.w.scope = packetDigest(w.scope, batchUpdate, 0, id)
					next = &snapshot{emptyTree(fixtureWidth * cfg.Span), emptyTree(fixtureWidth * cfg.Span)}
				}
				if name == "Folium" {
					if chained && pair >= 0 {
						s.nativeBlock = &chainedTrace.Blocks[pair]
					} else {
						trace, e := fixtureFolium(s.w, cfg, 1)
						if e != nil {
							return e
						}
						s.nativeBlock = &trace.Blocks[0]
					}
				}
				row, err := runSystemRow(&s, cfg, &costs, name, next)
				if err != nil {
					return fmt.Errorf("%s %s %d: %w", layout, name, pair, err)
				}
				if next != nil {
					row.Parent = &[2]digest{s.w.initial.debits.nodes[1], s.w.initial.credits.nodes[1]}
					expected := serialReference(&s.w)
					if !next.equal(&expected) {
						return fmt.Errorf("%s chain recovery at %d", name, pair)
					}
					parents[name] = next
				}
				if i == 0 {
					root = row.Root
				} else if root != row.Root {
					return fmt.Errorf("protocols produced different roots")
				}
				if pair < 0 {
					continue
				}
				row.Layout = layout
				row.Pair = pair
				if err = enc.Encode(row); err != nil {
					return err
				}
				times[name] = append(times[name], float64(row.TotalNS)/1e6)
				for _, p := range row.Phases {
					phases[name][p.Name] = append(phases[name][p.Name], float64(p.NS)/1e6)
				}
			}
		}
		for _, name := range protocols {
			m := summary{layout, name, distribution(times[name]), map[string]quantiles{}}
			for stage, v := range phases[name] {
				m.PhasesMS[stage] = distribution(v)
			}
			groups = append(groups, m)
		}
	}
	if err = z.Close(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	for _, file := range logs {
		if err = file.Close(); err != nil {
			return err
		}
		if err = os.Remove(file.Name()); err != nil {
			return err
		}
	}
	data, err := json.MarshalIndent(struct {
		ChainedWindows bool `json:",omitempty"`
		Config         deployment
		Calibration    hashCalibration
		TxIDHashNS     float64
		Groups         []summary
	}{chained, cfg, cal, txIDHashNS, groups}, "", "  ")
	if err != nil {
		return err
	}
	if err = os.WriteFile(filepath.Join(tmp, "summary.json"), data, 0644); err != nil {
		return err
	}
	return os.Rename(tmp, out)
}
