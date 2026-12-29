package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math/bits"
	"slices"
	"sync"
)

// NativeApplication runs inside an upstream PBFT process, or in an offline journal reader.
type NativeApplication struct {
	Cfg     NativeConfig
	Part    int
	state   snapshot
	keys    simKeys
	height  uint64
	updates []NativeCert
}

func NewNativeApplication(c NativeConfig, part int) (*NativeApplication, error) {
	if c.Span < 1 || c.Span&(c.Span-1) != 0 || c.Span > 1024 || c.Windows < 1 || c.Windows > 100 || part < 0 || part > 1 || (c.Protocol != "ours" && c.Protocol != "Folium" && c.Protocol != "Porygon") {
		return nil, fmt.Errorf("invalid native run configuration")
	}
	return &NativeApplication{Cfg: c, Part: part, state: nativeGenesis(c), keys: makeSimKeys()}, nil
}
func (a *NativeApplication) slot(height uint64) (int, string) {
	stages := []string{"L", "T"}
	switch a.Cfg.Protocol {
	case "Porygon":
		stages = []string{"L", "U", "T"}
	case "Folium":
		stages = []string{"T"}
	}
	w := int((height-1)/uint64(len(stages))) + 1
	if w > a.Cfg.Windows {
		return w, ""
	}
	return w, stages[(height-1)%uint64(len(stages))]
}
func (a *NativeApplication) call(n *nativeWindow, r *NativeRecord, kind string, owners *ownerRun) ([]NativeCert, error) {
	count := committees
	if kind == "owner" {
		count++
	}
	certs := make([]NativeCert, count)
	errs := make(chan error, count)
	var all sync.WaitGroup
	for g := 0; g < count; g++ {
		all.Add(1)
		go func(g int) {
			defer all.Done()
			req := NativeCall{Header: r.Header, Inputs: r.Inputs, Kind: kind, Task: g}
			height := bits.Len(uint(len(a.state.debits.values))) - 1
			first, number := 0, members
			if kind == "execute" {
				b := makeProofs(&n.w, &n.graph, &n.plan, g)
				for _, p := range b.proofs {
					req.Proofs = wireProof(req.Proofs, p, height)
				}
			} else if kind == "owner" {
				t, pos := owners.treeFor(g)
				if owners.folium {
					first, number = g%members, 1
					for pos > 1 {
						req.Path = append(req.Path, t.nodes[pos^1])
						pos /= 2
					}
				} else {
					for _, e := range owners.batches[g] {
						key := e.tx.payer
						if g == receiverGroup {
							key = e.tx.recipient
						}
						req.Proofs = wireProof(req.Proofs, t.open(key), height)
						req.Values = append(req.Values, e.value)
					}
				}
			}
			type answer struct {
				result NativeReply
				err    error
			}
			replies := make(chan answer, number)
			for i := first; i < first+number; i++ {
				go func(i int) {
					var v NativeReply
					err := nativeRPC(a.Cfg.Workers[i], "Worker.Handle", req, &v)
					replies <- answer{v, err}
				}(i)
			}
			need := min(number, quorum)
			votes := map[digest]*NativeCert{}
			for range number {
				v := <-replies
				if v.err != nil {
					continue
				}
				signed, err := a.signedBody(n, g, kind, v.result.Body)
				if err != nil || !a.validVote(g, kind, signed, v.result.ID, v.result.Signature) {
					continue
				}
				c := votes[signed]
				if c == nil {
					c = &NativeCert{Body: v.result.Body}
					votes[signed] = c
				}
				if slices.Contains(c.IDs, v.result.ID) {
					continue
				}
				c.IDs = append(c.IDs, v.result.ID)
				c.Signatures = append(c.Signatures, v.result.Signature)
				if len(c.IDs) == need {
					certs[g] = *c
					return
				}
			}
			errs <- fmt.Errorf("group %d lacks %d matching %s responses", g, need, kind)
		}(g)
	}
	all.Wait()
	close(errs)
	for err := range errs {
		return nil, err
	}
	return certs, nil
}
func (a *NativeApplication) signedBody(n *nativeWindow, g int, kind string, body []byte) (digest, error) {
	if kind == "witness" {
		ordered := encodeInputs(&n.w)
		h := packetDigest(n.w.scope, batchUpdate, g, ordered[g*a.Cfg.Span*8:(g+1)*a.Cfg.Span*8])
		if !bytes.Equal(h[:], body) {
			return digest{}, fmt.Errorf("witness does not bind ordered input")
		}
		return h, nil
	}
	v := n.mode
	if kind == "owner" {
		v = batchUpdate
	}
	return packetDigest(n.w.scope, v, g, body), nil
}
func (a *NativeApplication) validVote(g int, kind string, h digest, pid int, sig []byte) bool {
	start := g * members
	if kind == "owner" {
		start = ownerPID(g)
		if a.Cfg.Protocol == "Folium" && pid != start+g%members {
			return false
		}
	}
	return pid >= start && pid < start+members && ed25519.Verify(a.keys[pid].Public().(ed25519.PublicKey), h[:], sig)
}
func (a *NativeApplication) checkCert(n *nativeWindow, g int, kind string, c NativeCert) error {
	need := quorum
	if kind == "owner" && a.Cfg.Protocol == "Folium" {
		need = 1
	}
	if len(c.IDs) != need || len(c.Signatures) != need {
		return fmt.Errorf("wrong %s threshold", kind)
	}
	h, err := a.signedBody(n, g, kind, c.Body)
	if err != nil {
		return err
	}
	seen := map[int]bool{}
	for i, pid := range c.IDs {
		if seen[pid] || !a.validVote(g, kind, h, pid, c.Signatures[i]) {
			return fmt.Errorf("invalid %s certificate for group %d", kind, g)
		}
		seen[pid] = true
	}
	return nil
}

// The ordering role looks up each declared key in the committed snapshot and checks
// for intersecting access lists across execution committees before the L slot.
func nativeAccess(n *nativeWindow) ([]byte, error) {
	seen := map[[2]int]int{}
	var data []byte
	for group, txs := range n.w.tasks {
		for _, tx := range txs {
			for side, key := range [2]int{tx.payer, tx.recipient} {
				k := [2]int{side, key}
				if other, ok := seen[k]; ok {
					if other != group {
						return nil, fmt.Errorf("access conflict between groups %d and %d", other, group)
					}
					continue
				}
				seen[k] = group
				value := n.w.initial.debits.values[key]
				if side == 1 {
					value = n.w.initial.credits.values[key]
				}
				data = append(data, byte(group), byte(side))
				data = binary.BigEndian.AppendUint32(data, uint32(key))
				data = binary.BigEndian.AppendUint64(data, value)
			}
		}
	}
	d := packetDigest(n.w.scope, batchUpdate, committees, data)
	return d[:], nil
}
func (a *NativeApplication) execution(n *nativeWindow, certs []NativeCert) (map[int]simCertificate, error) {
	if len(certs) != committees {
		return nil, fmt.Errorf("missing execution results")
	}
	verified := map[int]simCertificate{}
	for g, c := range certs {
		if len(c.Body) != len(n.w.tasks[g])*writeBytes+materialSize(&n.plan.tasks[g], 0) {
			return nil, fmt.Errorf("execution result length")
		}
		if err := a.checkCert(n, g, "execute", c); err != nil {
			return nil, err
		}
		v := simCertificate{}
		copy(v.ids[:], c.IDs)
		for _, sig := range c.Signatures {
			v.packet = append(v.packet, sig...)
		}
		v.packet = append(v.packet, c.Body...)
		verified[g] = v
	}
	return verified, nil
}
func (a *NativeApplication) ownerRun(n *nativeWindow) (*ownerRun, error) {
	d := &distributedWindow{w: n.w, mode: n.mode, keys: &a.keys, cal: &hashCalibration{PacketNSByMaterial: map[int]float64{}}}
	o := &ownerRun{distributedWindow: d, cfg: deployment{Span: a.Cfg.Span}, folium: a.Cfg.Protocol == "Folium"}
	if !o.folium {
		v, err := a.execution(n, a.updates)
		if err != nil {
			return nil, err
		}
		o.stored = v
	}
	return o, o.route()
}
func (a *NativeApplication) materialize(n *nativeWindow, r *NativeRecord) (*snapshot, error) {
	if a.Cfg.Protocol == "ours" {
		v, err := a.execution(n, r.Execution)
		if err != nil {
			return nil, err
		}
		ws := newWorkspace(len(a.state.debits.values))
		var k [committees]signer
		var results [committees]taskResult
		var stats runStats
		for i := range k {
			k[i], err = v[i].signers(i, &a.keys)
			if err != nil {
				return nil, err
			}
			results[i].packet = v[i].packet
			stats.boundaries += len(n.plan.tasks[i].roots)
		}
		if err := installWindow(&n.w, n.mode, &k, &ws, &n.plan, &results, &stats); err != nil {
			return nil, err
		}
		return &ws.next, nil
	}
	o, err := a.ownerRun(n)
	if err != nil {
		return nil, err
	}
	if len(r.Owners) != len(o.outputs) {
		return nil, fmt.Errorf("incomplete owner groups")
	}
	for g, c := range r.Owners {
		_, pos := o.treeFor(g)
		size := 64 + 32*(bits.Len(uint(pos))-1)
		if o.folium {
			size += 40 * len(o.batches[g])
		}
		if len(c.Body) != size {
			return nil, fmt.Errorf("invalid owner body size")
		}
		if err := a.checkCert(n, g, "owner", c); err != nil {
			return nil, err
		}
		o.outputs[g] = ownerOutput{group: g, body: c.Body, ids: c.IDs, signatures: c.Signatures}
	}
	o.combine()
	if o.err != nil {
		return nil, o.err
	}
	o.publication.slot.roots = o.roots
	out := snapshot{emptyTree(len(a.state.debits.values)), emptyTree(len(a.state.credits.values))}
	_, err = o.validateEvidence(o.evidence(), true, &out)
	return &out, err
}
func (a *NativeApplication) Propose(height uint64) ([]byte, error) {
	if height != a.height+1 {
		return nil, fmt.Errorf("proposal height %d after %d", height, a.height)
	}
	index, stage := a.slot(height)
	if stage == "" {
		return nil, nil
	}
	h := NativeHeader{a.Cfg.Protocol, a.Part, index, nativeRoots(&a.state)}
	n := nativeSchedule(a.Cfg, h, &a.state)
	r := NativeRecord{Header: h, Stage: stage, Inputs: encodeInputs(&n.w)}
	var err error
	switch stage {
	case "L":
		if a.Cfg.Protocol == "Porygon" {
			r.Access, err = nativeAccess(&n)
			if err != nil {
				return nil, err
			}
		}
		r.Witness, err = a.call(&n, &r, "witness", nil)
	case "U":
		r.Execution, err = a.call(&n, &r, "execute", nil)
	case "T":
		if a.Cfg.Protocol == "ours" {
			r.Execution, err = a.call(&n, &r, "execute", nil)
		} else {
			var o *ownerRun
			o, err = a.ownerRun(&n)
			if err == nil {
				r.Owners, err = a.call(&n, &r, "owner", o)
			}
		}
		if err == nil {
			var next *snapshot
			next, err = a.materialize(&n, &r)
			if err == nil {
				r.Roots = nativeRoots(next)
			}
		}
	}
	if err != nil {
		return nil, err
	}
	return json.Marshal(r)
}
func (a *NativeApplication) Apply(height uint64, data []byte, commit bool) (*NativeRecord, error) {
	if height == 0 || height != a.height+1 {
		return nil, fmt.Errorf("nonconsecutive native height %d after %d", height, a.height)
	}
	idx, stage := a.slot(height)
	if stage == "" {
		if len(data) > 0 {
			return nil, fmt.Errorf("extra payload")
		}
		if commit {
			a.height = height
		}
		return nil, nil
	}
	var r NativeRecord
	if err := json.Unmarshal(data, &r); err != nil {
		return nil, err
	}
	if r.Header != (NativeHeader{a.Cfg.Protocol, a.Part, idx, nativeRoots(&a.state)}) || r.Stage != stage {
		return nil, fmt.Errorf("wrong protocol, parent or slot")
	}
	n := nativeSchedule(a.Cfg, r.Header, &a.state)
	if err := n.readInputs(r.Inputs); err != nil {
		return nil, err
	}
	var next *snapshot
	if stage == "L" && a.Cfg.Protocol == "Porygon" {
		access, err := nativeAccess(&n)
		if err != nil || !bytes.Equal(access, r.Access) {
			return nil, fmt.Errorf("invalid ordering access lookup")
		}
	} else if len(r.Access) > 0 {
		return nil, fmt.Errorf("unexpected ordering access lookup")
	}
	switch stage {
	case "L":
		if len(r.Witness) != committees || len(r.Execution)+len(r.Owners) != 0 {
			return nil, fmt.Errorf("bad availability list")
		}
		for g, c := range r.Witness {
			if err := a.checkCert(&n, g, "witness", c); err != nil {
				return nil, err
			}
		}
	case "U":
		if len(r.Witness)+len(r.Owners) != 0 {
			return nil, fmt.Errorf("unexpected update section")
		}
		if _, err := a.execution(&n, r.Execution); err != nil {
			return nil, err
		}
	case "T":
		if len(r.Witness) > 0 || (a.Cfg.Protocol == "ours" && len(r.Owners) > 0) || (a.Cfg.Protocol != "ours" && len(r.Execution) > 0) {
			return nil, fmt.Errorf("unexpected final section")
		}
		var err error
		next, err = a.materialize(&n, &r)
		if err != nil {
			return nil, err
		}
		expected := serialReference(&n.w)
		if !next.equal(&expected) || nativeRoots(next) != r.Roots {
			return nil, fmt.Errorf("certificate state differs from ordered transfers")
		}
	}
	if stage != "T" && r.Roots != ([2]digest{}) {
		return nil, fmt.Errorf("unexpected final roots")
	}
	if commit {
		a.height = height
		if stage == "U" {
			a.updates = r.Execution
		}
		if next != nil {
			a.state = *next
			a.updates = nil
		}
	}
	return &r, nil
}
func nativeContentID(data []byte) digest { return keccak256(data) }
