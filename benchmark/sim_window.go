package main

import (
	"crypto/ed25519"
	"fmt"
	"math/bits"
	"os"
	"time"
)

type deployment struct {
	StorageBPS       int64    `json:"storage_link_bps"`
	Span             int      `json:"transfers_per_task"`
	Depths           []int    `json:"chain_depths"`
	Layouts          []string `json:"layouts"`
	Samples, Warmups int
	LinkBPS          int64 `json:"link_bps"`
	PropagationNS    int64 `json:"propagation_ns"`
}
type memberInbox struct {
	proofs  *proofBundle
	certs   map[int]simCertificate
	started bool
}
type vote struct {
	pid  int
	hash digest
	sig  []byte
}
type voteCollector struct {
	body   []byte
	hash   digest
	votes  []vote
	issued bool
}
type distributedWindow struct {
	nativeBlock    *foliumBlock
	systemTimeline bool
	prefetchOwner  func()
	// Alternative evidence carried by normalized ordering slots in the system comparison.
	checkEvidence      func(int, func())
	externalMeta       []byte
	externalCheckpoint bool
	collectKV          bool
	localQC            bool
	publication        publication
	replicaFiles       []*os.File
	replicaScratch     *workspace

	w           window
	graph       dependencies
	plan        plan
	mode        mode
	keys        *simKeys
	cal         *hashCalibration
	net         simNetwork
	inboxes     [storagePID]memberInbox
	collectors  [committees]voteCollector
	projections [committees][committees]voteCollector
	stored      map[int]simCertificate
	scratch     *workspace
	err         error
	sample      simulationSample
}
type simulationSample struct {
	DurableNS, ConfirmedNS, PublishedNS                                          int64
	Layout, Policy                                                               string
	Depth, Repetition, Transactions, Edges, Boundaries                           int
	LastCertificateNS, MaterializedNS                                            int64
	DebitRoot, CreditRoot                                                        string
	ExecutionTreeHashes, StorageTreeHashes, OldRootHashes, ProofBytes, LinkBytes int
	CPU                                                                          []cpuSample
	Messages                                                                     []messageSample
}

func (s *distributedWindow) tryExecute(pid int) {
	box := &s.inboxes[pid]
	task := pid / members
	if box.started || box.proofs == nil || len(box.certs) != len(s.graph.pred[task]) {
		return
	}
	box.started = true
	p := &s.plan.tasks[task]
	start := time.Now()
	versions := make(map[int]simCertificate, len(box.certs))
	for _, pred := range s.graph.pred[task] {
		projection, err := s.readProjection(box.certs[pred], pred, task)
		versions[pred] = projection
		if err != nil {
			s.err = err
			return
		}
	}
	body, err := executeMember(&s.w, &s.graph, task, p, *box.proofs, versions, &s.scratch.tasks[task])
	if err != nil {
		s.err = err
		return
	}
	d := packetDigest(s.w.scope, s.mode, task, body)
	v := vote{pid, d, ed25519.Sign(s.keys[pid], d[:])}
	var projections [committees][]byte
	var votes [committees]vote
	for _, child := range s.graph.succ[task] {
		projections[child] = s.graph.project(task, child, d, body)
		h := packetDigest(s.w.scope, s.mode, task+committees, projections[child])
		votes[child] = vote{pid, h, ed25519.Sign(s.keys[pid], h[:])}
	}
	raw := time.Since(start)
	count := len(box.proofs.proofs)
	leaves := len(s.w.initial.credits.values)
	builtLeaves := leafCount(p.nodes, leaves)
	hashNS := s.cal.treeNS(count+builtLeaves, count*(bits.Len(uint(leaves))-1)+len(p.nodes)-builtLeaves) + s.cal.packetNS(len(body))
	for _, pred := range s.graph.pred[task] {
		hashNS += s.cal.packetNS(len(box.certs[pred].packet) - signatureBytes)
	}
	for _, child := range s.graph.succ[task] {
		hashNS += s.cal.packetNS(len(projections[child]))
	}
	s.net.work(pid, "execute_and_sign", raw, hashNS, func() {
		leader := task * members
		if pid == leader {
			s.collectors[task].body = body
			s.collectors[task].hash = d
			for _, child := range s.graph.succ[task] {
				c := &s.projections[task][child]
				c.body, c.hash = projections[child], votes[child].hash
			}
			s.tryCertify(task)
		}
		s.net.send("Vote", pid, leader, task, (1+len(s.graph.succ[task]))*(len(d)+len(v.sig)), func() {
			begin := time.Now()
			valid := ed25519.Verify(ed25519.PublicKey(s.keys[pid][ed25519.SeedSize:]), v.hash[:], v.sig)
			for _, child := range s.graph.succ[task] {
				q := votes[child]
				valid = valid && ed25519.Verify(ed25519.PublicKey(s.keys[pid][ed25519.SeedSize:]), q.hash[:], q.sig)
			}
			elapsed := time.Since(begin)
			if !valid {
				s.err = fmt.Errorf("invalid member vote")
				return
			}
			s.net.work(leader, "verify_vote", elapsed, 0, func() {
				s.collectors[task].votes = append(s.collectors[task].votes, v)
				for _, child := range s.graph.succ[task] {
					c := &s.projections[task][child]
					c.votes = append(c.votes, votes[child])
				}
				s.tryCertify(task)
			})
		})
	})
}

func formCertificate(task int, c *voteCollector) (simCertificate, bool) {
	var cert simCertificate
	if c.body == nil || len(c.votes) < quorum {
		return cert, false
	}
	seen := [members]bool{}
	count := 0
	for _, v := range c.votes {
		if v.pid < 0 || v.pid/members != task || v.hash != c.hash || seen[v.pid%members] {
			continue
		}
		seen[v.pid%members] = true
		cert.ids[count] = v.pid
		cert.packet = append(cert.packet, v.sig...)
		count++
		if count == quorum {
			cert.packet = append(cert.packet, c.body...)
			return cert, true
		}
	}
	return cert, false
}
func (s *distributedWindow) tryCertify(task int) {
	c := &s.collectors[task]
	if c.issued {
		return
	}
	begin := time.Now()
	cert, ready := formCertificate(task, c)
	if !ready {
		return
	}
	var edges [committees]simCertificate
	for _, child := range s.graph.succ[task] {
		p, ok := formCertificate(task, &s.projections[task][child])
		if !ok {
			return
		}
		edges[child] = p
	}
	raw := time.Since(begin)
	c.issued = true
	s.net.work(task*members, "assemble_certificate", raw, 0, func() {
		s.sample.LastCertificateNS = max(s.sample.LastCertificateNS, s.net.now)
		bytes := len(cert.packet) + quorum // global member IDs fit in one byte
		for _, child := range s.graph.succ[task] {
			for m := range members {
				pid := child*members + m
				s.net.send("Versions", task*members, pid, task, len(edges[child].packet)+quorum, func() {
					s.inboxes[pid].certs[task] = edges[child]
					s.tryExecute(pid)
				})
			}
		}
		dst, kind := storagePID, "Install"
		if s.collectKV {
			dst, kind = orderPID, "ReturnKV"
		}
		s.net.send(kind, task*members, dst, task, bytes, func() {
			s.stored[task] = cert
			if len(s.stored) == committees {
				if s.collectKV {
					s.sample.MaterializedNS = s.net.now
					return
				}
				s.install()
			}
		})
	})
}
func (s *distributedWindow) install() {
	stats, raw, hashNS, err := s.verifyInstall(s.stored, s.scratch)
	if err != nil {
		s.err = err
		return
	}
	total := stats.debitHashes + stats.storageHashes
	s.sample.StorageTreeHashes = total
	s.sample.OldRootHashes = stats.oldRootHashes
	s.net.work(storagePID, "verify_and_install", raw, hashNS, func() {
		s.sample.MaterializedNS = s.net.now
		s.beginPublication()
	})
}

func (s *distributedWindow) verifyInstall(certs map[int]simCertificate, scratch *workspace) (stats runStats, raw time.Duration, hashNS float64, err error) {
	var packets [committees]taskResult
	var keys [committees]signer
	start := time.Now()
	for i := range packets {
		c := certs[i]
		key, err := c.signers(i, s.keys)
		if err != nil {
			return stats, 0, 0, err
		}
		keys[i] = key
		packets[i].packet = c.packet
	}
	stats = runStats{boundaries: s.sample.Boundaries}
	err = installWindow(&s.w, s.mode, &keys, scratch, &s.plan, &packets, &stats)
	raw = time.Since(start)
	if err != nil {
		return stats, 0, 0, err
	}
	leaves := len(s.w.initial.debits.values)
	count := func(items []bool) int {
		v := 0
		for _, on := range items[leaves:] {
			if on {
				v++
			}
		}
		return v
	}
	debits := count(scratch.output.debits.touched)
	credits := count(scratch.output.credits.touched)
	for _, p := range s.plan.tasks {
		credits -= leafCount(p.nodes, leaves)
	}
	total := stats.debitHashes + stats.storageHashes
	hashNS = s.cal.treeNS(debits+credits, total-debits-credits+stats.oldRootHashes)
	for _, c := range certs {
		hashNS += s.cal.packetNS(len(c.packet) - signatureBytes)
	}
	return stats, raw, hashNS, nil
}

func storageRate(config deployment) int64 {
	if config.StorageBPS > 0 {
		return config.StorageBPS
	}
	return config.LinkBPS
}

// The objective is the change relative to all-storage. Include certificate
// waits along dependency chains. Only the install path carries node bytes.
func dependencyScore(g *dependencies, w *window, costs *placementCosts, config deployment) func(placementWork) float64 {
	height := bits.Len(uint(len(w.initial.credits.values))) - 1
	var baseWork [committees]float64
	var edgeBytes [committees][committees]int
	for task, txs := range w.tasks {
		for _, p := range g.pred[task] {
			edgeBytes[p][task] = signatureBytes + quorum + 33
			g.viewPositions(p, task, func(int, int) { edgeBytes[p][task] += 10 })
		}
		openings := 0
		for _, ref := range g.inputs[task] {
			if ref.payer == snapshotRef {
				openings++
			}
			if ref.recipient == snapshotRef {
				openings++
			}
		}
		baseWork[task] = costs.treeNS(openings, openings*height) + float64(len(txs)*writeBytes)*costs.DigestNSPerByte
	}
	critical := func(work placementWork) float64 {
		var finish [committees]float64
		var last float64
		for task := range w.tasks {
			var ready float64
			for _, pred := range g.pred[task] {
				bodyBytes := edgeBytes[pred][task]
				transfer := float64(bodyBytes)*8e9/float64(config.LinkBPS) + float64(config.PropagationNS)
				ready = max(ready, finish[pred]+transfer)
			}
			finish[task] = ready + baseWork[task] + work.workerNS[task] + float64(config.PropagationNS)
			last = max(last, finish[task]+wireNS(work.materialByTask[task], storageRate(config)))
		}
		return last
	}
	base := critical(placementWork{})
	return func(work placementWork) float64 {
		return critical(work) - base + costs.storeMaterialNS(work.bytes) + float64(work.anchors)*costs.ParentNS - costs.treeNS(work.leaves, work.parents)
	}
}
func (s *distributedWindow) run(config deployment, costs *placementCosts) error {
	start := time.Now()
	s.graph = versionGraph(&s.w)
	switch s.mode {
	case spliceSubtrees:
		s.plan = planSubtrees(&s.w)
	case adaptivePrefixUpdate:
		s.plan = s.scratch.planner.planWithScore(&s.w, costs, true, dependencyScore(&s.graph, &s.w, costs, config))
	}
	body := scopeMaterial(&s.w, &s.plan)
	s.w.scope = packetDigest(digest{}, s.mode, 0, body)
	raw := time.Since(start)
	for t, p := range s.plan.tasks {
		s.sample.Boundaries += len(p.roots)
		s.sample.ExecutionTreeHashes += len(p.nodes)
		s.sample.Edges += len(s.graph.pred[t])
		s.sample.Transactions += len(s.w.tasks[t])
	}
	s.stored = make(map[int]simCertificate)
	s.net = simNetwork{bps: config.LinkBPS, storageBPS: config.StorageBPS, propagation: config.PropagationNS, free: map[int]int64{}}
	if s.systemTimeline {
		s.net.cpuFree = map[int]int64{}
	}
	s.net.work(storagePID, "derive_plan", raw, s.cal.packetNS(len(body)), func() {
		if s.prefetchOwner != nil {
			s.prefetchOwner()
		}
		for pid := range s.inboxes {
			task := pid / members
			s.inboxes[pid].certs = make(map[int]simCertificate)
			s.net.send("GetOpenings", pid, storagePID, task, 0, func() {
				begin := time.Now()
				proofs := makeProofs(&s.w, &s.graph, &s.plan, task)
				elapsed := time.Since(begin)
				s.net.work(storagePID, "open_snapshot", elapsed, 0, func() {
					size := proofBytes(proofs, len(s.w.initial.credits.values))
					s.sample.ProofBytes += size
					s.net.send("Openings", storagePID, pid, task, size, func() {
						s.inboxes[pid].proofs = &proofs
						s.tryExecute(pid)
					})
				})
			})
		}
	})
	s.net.drain()
	if s.err != nil {
		return s.err
	}
	if s.collectKV {
		if len(s.stored) != committees {
			return fmt.Errorf("incomplete execution results")
		}
		return nil
	}
	if s.sample.PublishedNS <= 0 {
		return fmt.Errorf("window failed to materialize")
	}
	s.sample.CPU = s.net.cpu
	s.sample.Messages = s.net.messages
	for _, m := range s.net.messages {
		s.sample.LinkBytes += m.Bytes
	}
	return s.checkSerial()
}
func (s *distributedWindow) checkSerial() error {
	debits := append([]uint64(nil), s.w.initial.debits.values...)
	credits := append([]uint64(nil), s.w.initial.credits.values...)
	for task, txs := range s.w.tasks {
		c := s.stored[task]
		for i, tx := range txs {
			if debits[tx.payer] > 0 {
				debits[tx.payer]--
				credits[tx.recipient]++
			}
			ref := writeRef{task, i}
			d, err := versionValue(ref, tx.payer, task, false, c.packet[signatureBytes:], nil)
			if err != nil {
				return err
			}
			v, err := versionValue(ref, tx.recipient, task, true, c.packet[signatureBytes:], nil)
			if err != nil {
				return err
			}
			if d != debits[tx.payer] || v != credits[tx.recipient] {
				return fmt.Errorf("serial version mismatch at %d/%d", task, i)
			}
		}
	}
	ref := snapshot{treeFromValues(debits), treeFromValues(credits)}
	if !ref.equal(&s.scratch.next) {
		return fmt.Errorf("serial state mismatch")
	}
	s.sample.DebitRoot = fmt.Sprintf("%x", ref.debits.nodes[1])
	s.sample.CreditRoot = fmt.Sprintf("%x", ref.credits.nodes[1])
	return nil
}
