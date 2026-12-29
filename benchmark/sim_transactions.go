package main

import (
	"crypto/ed25519"
	"encoding/binary"
	"fmt"
	"math/bits"
)

const (
	orderReplicas    = 4
	orderQuorum      = 2*((orderReplicas-1)/3) + 1
	storeReplicas    = 3
	storagePID       = committees * members
	orderPID         = storagePID + storeReplicas
	publisherPID     = orderPID + orderReplicas
	calibrationSpan  = 256
	calibrationBatch = committees * calibrationSpan
	// The static calibration fixture commits one power-of-two debit subtree
	// per committee, with trailing empty subtrees for the legacy 10-way split.
	fixtureWidth = max(16, committees)
)

var fixtureDepth = bits.TrailingZeros(fixtureWidth)

type writeRef struct{ task, offset int }

var snapshotRef = writeRef{-1, -1}

type inputRefs struct{ payer, recipient writeRef }
type dependencies struct {
	inputs     [committees][]inputRefs
	pred, succ [committees][]int
}

func versionGraph(w *window) dependencies {
	var g dependencies
	lastDebit, lastCredit := map[int]writeRef{}, map[int]writeRef{}
	for t, txs := range w.tasks {
		parents := [committees]bool{}
		for i, tx := range txs {
			d, ok := lastDebit[tx.payer]
			if !ok {
				d = snapshotRef
			}
			c, ok := lastCredit[tx.recipient]
			if !ok {
				c = snapshotRef
			}
			g.inputs[t] = append(g.inputs[t], inputRefs{d, c})
			for _, r := range []writeRef{d, c} {
				if r.task >= 0 && r.task != t {
					parents[r.task] = true
				}
			}
			lastDebit[tx.payer], lastCredit[tx.recipient] = writeRef{t, i}, writeRef{t, i}
		}
		for p, yes := range parents {
			if yes {
				g.pred[t] = append(g.pred[t], p)
				g.succ[p] = append(g.succ[p], t)
			}
		}
	}
	return g
}

func simWindow(span, localized, depth int) window {
	w := makeWindowLayout(workload{span, span}, localized)
	for t := 1; t < committees; t++ {
		if t%depth != 0 {
			w.tasks[t][0].payer = w.tasks[t-1][0].payer
		}
	}
	return w
}

// Bind the ordered input, both snapshot roots, task boundaries, configuration and
// selected root positions. Dependencies are uniquely derivable from this input.
func scopeMaterial(w *window, p *plan) []byte {
	b := []byte("icdcs-transfer-window-v1")
	b = append(b, w.initial.debits.nodes[1][:]...)
	b = append(b, w.initial.credits.nodes[1][:]...)
	b = append(b, committees, members, quorum)
	for t, txs := range w.tasks {
		b = binary.BigEndian.AppendUint32(b, uint32(len(txs)))
		for _, tx := range txs {
			b = binary.BigEndian.AppendUint16(b, uint16(tx.payer))
			b = binary.BigEndian.AppendUint16(b, uint16(tx.recipient))
		}
		b = binary.BigEndian.AppendUint32(b, uint32(len(p.tasks[t].roots)))
		for _, pos := range p.tasks[t].roots {
			b = binary.BigEndian.AppendUint16(b, uint16(pos))
		}
	}
	return b
}

type simKeys [publisherPID + 1 + members]ed25519.PrivateKey

func makeSimKeys() simKeys {
	var keys simKeys
	for pid := range keys {
		seed := keccak256([]byte(fmt.Sprintf("simulation-member-%d", pid)))
		keys[pid] = ed25519.NewKeyFromSeed(seed[:])
	}
	return keys
}

type simCertificate struct {
	packet []byte // quorum signatures then canonical transaction outputs and tree material
	ids    [quorum]int
}

func (c simCertificate) signers(task int, keys *simKeys) (signer, error) {
	var s signer
	seen := [members]bool{}
	for i, pid := range c.ids {
		if pid < task*members || pid >= (task+1)*members || seen[pid%members] {
			return s, fmt.Errorf("invalid signer %d for task %d", pid, task)
		}
		seen[pid%members] = true
		s.public[i] = ed25519.PublicKey(keys[pid][ed25519.SeedSize:])
	}
	return s, nil
}
func (c simCertificate) verify(w *window, task int, variant mode, keys *simKeys) error {
	s, err := c.signers(task, keys)
	if err != nil {
		return err
	}
	if len(c.packet) < signatureBytes+len(w.tasks[task])*writeBytes {
		return fmt.Errorf("incomplete version records")
	}
	d := packetDigest(w.scope, variant, task, c.packet[signatureBytes:])
	for i, key := range s.public {
		if !ed25519.Verify(key, d[:], c.packet[i*ed25519.SignatureSize:(i+1)*ed25519.SignatureSize]) {
			return fmt.Errorf("bad task %d certificate", task)
		}
	}
	return nil
}

type proofBundle struct{ proofs []opening }

func makeProofs(w *window, g *dependencies, p *plan, t int) proofBundle {
	var b proofBundle
	for i, tx := range w.tasks[t] {
		r := g.inputs[t][i]
		if r.payer == snapshotRef {
			b.proofs = append(b.proofs, w.initial.debits.open(tx.payer))
		}
		if r.recipient == snapshotRef || len(p.tasks[t].roots) > 0 {
			b.proofs = append(b.proofs, w.initial.credits.open(tx.recipient))
		}
	}
	return b
}

func versionValue(r writeRef, key, task int, credit bool, material []byte, received map[int]simCertificate) (uint64, error) {
	body := material
	if r.task != task {
		c, ok := received[r.task]
		if !ok {
			return 0, fmt.Errorf("version from task %d missing", r.task)
		}
		body = c.packet[signatureBytes:]
	}
	if r.offset < 0 || (r.offset+1)*writeBytes > len(body) {
		return 0, fmt.Errorf("invalid version position")
	}
	row := body[r.offset*writeBytes:]
	k, v := 0, 4
	if credit {
		k, v = 2, 12
	}
	if int(binary.BigEndian.Uint16(row[k:])) != key {
		return 0, fmt.Errorf("version key mismatch")
	}
	return binary.BigEndian.Uint64(row[v:]), nil
}
func executeMember(w *window, g *dependencies, task int, p *taskPlan, proofs proofBundle, inbox map[int]simCertificate, scratch *taskScratch) ([]byte, error) {
	leaves := len(w.initial.credits.values)
	build := len(p.roots) > 0
	var view hashes
	if build {
		view = scratch.view
		clear(scratch.credits.touched)
	}
	body := make([]byte, 0, materialSize(p, len(w.tasks[task])))
	cursor := 0
	read := func(ref writeRef, key int, credit bool) (uint64, error) {
		var old uint64
		if ref == snapshotRef || credit && build {
			if cursor >= len(proofs.proofs) {
				return 0, fmt.Errorf("missing opening")
			}
			open := proofs.proofs[cursor]
			cursor++
			root := w.initial.debits.nodes[1]
			var dst hashes
			if credit {
				root = w.initial.credits.nodes[1]
				dst = view
			}
			if !open.verify(key, leaves, root, dst) {
				return 0, fmt.Errorf("bad snapshot opening")
			}
			old = open.value
		}
		if ref == snapshotRef {
			return old, nil
		}
		return versionValue(ref, key, task, credit, body, inbox)
	}
	for i, tx := range w.tasks[task] {
		r := g.inputs[task][i]
		d, err := read(r.payer, tx.payer, false)
		if err != nil {
			return nil, err
		}
		c, err := read(r.recipient, tx.recipient, true)
		if err != nil {
			return nil, err
		}
		if d > 0 {
			d--
			c++
		}
		body = binary.BigEndian.AppendUint16(body, uint16(tx.payer))
		body = binary.BigEndian.AppendUint16(body, uint16(tx.recipient))
		body = binary.BigEndian.AppendUint64(body, d)
		body = binary.BigEndian.AppendUint64(body, c)
		if build {
			scratch.credits.put(tx.recipient, c)
		}
	}
	if cursor != len(proofs.proofs) {
		return nil, fmt.Errorf("unexpected opening")
	}
	for _, pos := range p.roots {
		next, _ := scratch.credits.rebuild(pos, scratch.view, scratch.next)
		body = binary.BigEndian.AppendUint16(body, uint16(pos))
		body = append(body, scratch.view[pos][:]...)
		body = append(body, next[:]...)
	}
	for _, pos := range p.nodes {
		body = binary.BigEndian.AppendUint16(body, uint16(pos))
		body = append(body, scratch.next[pos][:]...)
	}
	return body, nil
}
func leafCount(nodes []int, leaves int) int {
	n := 0
	for _, pos := range nodes {
		if pos >= leaves {
			n++
		}
	}
	return n
}
func proofBytes(b proofBundle, leaves int) int {
	return len(b.proofs) * (8 + digestSize*(bits.Len(uint(leaves))-1))
}

// The fixed-width experiment has separate debit and credit trees. Only
// external references in the consumer's declared read order appear on the
// version link. The full packet commitment binds the signed projection.
func (g *dependencies) viewPositions(from, to int, visit func(int, int)) {
	for _, refs := range g.inputs[to] {
		for side, r := range [2]writeRef{refs.payer, refs.recipient} {
			if r.task == from {
				visit(r.offset*writeBytes+side*2, r.offset*writeBytes+4+side*8)
			}
		}
	}
}

func (g *dependencies) project(from, to int, full digest, body []byte) []byte {
	view := append([]byte{byte(to)}, full[:]...)
	g.viewPositions(from, to, func(k, v int) { view = append(view, body[k:k+2]...); view = append(view, body[v:v+8]...) })
	return view
}

func (s *distributedWindow) readProjection(c simCertificate, from, to int) (simCertificate, error) {
	if len(c.packet) < signatureBytes+33 || int(c.packet[signatureBytes]) != to {
		return c, fmt.Errorf("wrong consumer")
	}
	signer, err := c.signers(from, s.keys)
	if err != nil {
		return c, err
	}
	data := c.packet[signatureBytes:]
	d := packetDigest(s.w.scope, s.mode, from+committees, data)
	for i, k := range signer.public {
		if !ed25519.Verify(k, d[:], c.packet[i*ed25519.SignatureSize:][:ed25519.SignatureSize]) {
			return c, fmt.Errorf("invalid version signature")
		}
	}
	data = data[33:]
	expanded := make([]byte, signatureBytes+len(s.w.tasks[from])*writeBytes)
	s.graph.viewPositions(from, to, func(k, v int) {
		if len(data) < 10 {
			err = fmt.Errorf("truncated version")
			return
		}
		copy(expanded[signatureBytes+k:], data[:2])
		copy(expanded[signatureBytes+v:], data[2:10])
		data = data[10:]
	})
	if len(data) != 0 {
		err = fmt.Errorf("unexpected version data")
	}
	c.packet = expanded
	return c, err
}
