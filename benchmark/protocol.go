package main

import (
	"crypto/ed25519"
	"encoding/binary"
	"fmt"
	"math/bits"
	"time"

	"golang.org/x/crypto/sha3"
)

const (
	quorum         = 2*((members-1)/3) + 1
	writeBytes     = 20
	rootBytes      = 2 + 2*digestSize
	nodeBytes      = 2 + digestSize
	signatureBytes = quorum * ed25519.SignatureSize
)

type mode byte

const (
	batchUpdate mode = iota
	spliceSubtrees
	adaptiveUpdate
	adaptivePrefixUpdate
)

type transfer struct {
	payer, recipient int
}

type snapshot struct {
	debits, credits tree
}

type window struct {
	tasks   [committees][]transfer
	initial *snapshot
	scope   digest
}

type taskPlan struct {
	roots []int
	nodes []int
}

type plan struct {
	owners []uint32
	tasks  [committees]taskPlan
	cut    []bool
	proof  []bool
}

func markOwners(w *window) []uint32 {
	leaves := len(w.initial.credits.values)
	owners := make([]uint32, 2*leaves)
	markOwnerLeaves(w, owners[leaves:])
	for pos := leaves - 1; pos > 0; pos-- {
		owners[pos] = owners[2*pos] | owners[2*pos+1]
	}
	return owners
}

func markOwnerLeaves(w *window, owners []uint32) {
	for task, transfers := range w.tasks {
		for _, tx := range transfers {
			// Window order is task order, then transaction position within the task.
			owners[tx.recipient] = 1 << task
		}
	}
}

func planSubtrees(w *window) plan {
	p := plan{owners: markOwners(w)}
	for pos, owners := range p.owners {
		if bits.OnesCount32(owners) == 1 {
			task := &p.tasks[bits.TrailingZeros32(owners)]
			task.nodes = append(task.nodes, pos)
			if p.owners[pos/2] != owners {
				task.roots = append(task.roots, pos)
			}
		}
	}
	return p
}

func materialSize(p *taskPlan, transfersEach int) int {
	return writeBytes*transfersEach + rootBytes*len(p.roots) + nodeBytes*len(p.nodes)
}

type signer struct {
	private [quorum]ed25519.PrivateKey
	public  [quorum]ed25519.PublicKey
}

func benchmarkKeys() [committees]signer {
	var keys [committees]signer
	for task := range keys {
		for member := 0; member < quorum; member++ {
			seed := keccak256([]byte{byte(task), byte(member)})
			private := ed25519.NewKeyFromSeed(seed[:])
			keys[task].private[member] = private
			keys[task].public[member] = private.Public().(ed25519.PublicKey)
		}
	}
	return keys
}

func packetDigest(scope digest, variant mode, task int, material []byte) digest {
	h := sha3.NewLegacyKeccak256()
	h.Write(scope[:])
	h.Write([]byte{byte(variant), byte(task)})
	h.Write(material)
	var result digest
	h.Sum(result[:0])
	return result
}

type taskResult struct {
	packet []byte
	hashes int
	build  time.Duration
	finish time.Duration
}

type taskScratch struct {
	credits    changes
	view, next hashes
}

func newTaskScratch(leaves int) taskScratch {
	return taskScratch{
		credits: newChanges(leaves),
		view:    make(hashes, 2*leaves),
		next:    make(hashes, 2*leaves),
	}
}

func executeTask(w *window, task int, variant mode, p *taskPlan, keys *signer, scratch *taskScratch) taskResult {
	packet := make([]byte, signatureBytes, signatureBytes+materialSize(p, len(w.tasks[task])))
	leaves := len(w.initial.credits.values)
	var creditView hashes
	buildSubtrees := len(p.roots) > 0
	if buildSubtrees {
		clear(scratch.credits.touched)
		creditView = scratch.view
	}
	for _, tx := range w.tasks[task] {
		payer := w.initial.debits.open(tx.payer)
		recipient := w.initial.credits.open(tx.recipient)
		if !payer.verify(tx.payer, leaves, w.initial.debits.nodes[1], nil) ||
			!recipient.verify(tx.recipient, leaves, w.initial.credits.nodes[1], creditView) ||
			payer.value < 1 {
			panic("invalid benchmark input")
		}
		newCredit := recipient.value + 1
		packet = binary.BigEndian.AppendUint16(packet, uint16(tx.payer))
		packet = binary.BigEndian.AppendUint16(packet, uint16(tx.recipient))
		packet = binary.BigEndian.AppendUint64(packet, payer.value-1)
		packet = binary.BigEndian.AppendUint64(packet, newCredit)
		if buildSubtrees {
			scratch.credits.put(tx.recipient, newCredit)
		}
	}

	result := taskResult{}
	if buildSubtrees {
		start := time.Now()
		for _, pos := range p.roots {
			_, count := scratch.credits.rebuild(pos, scratch.view, scratch.next)
			result.hashes += count
		}
		result.build = time.Since(start)
		for _, pos := range p.roots {
			packet = binary.BigEndian.AppendUint16(packet, uint16(pos))
			packet = append(packet, scratch.view[pos][:]...)
			packet = append(packet, scratch.next[pos][:]...)
		}
		for _, pos := range p.nodes {
			packet = binary.BigEndian.AppendUint16(packet, uint16(pos))
			packet = append(packet, scratch.next[pos][:]...)
		}
	}
	d := packetDigest(w.scope, variant, task, packet[signatureBytes:])
	for member, key := range keys.private {
		copy(packet[member*ed25519.SignatureSize:], ed25519.Sign(key, d[:]))
	}
	result.packet = packet
	return result
}

type collected struct {
	debits, credits changes
	oldRoots        hashes
	newNodes        hashes
}

func newCollected(leaves int) collected {
	return collected{
		debits:   newChanges(leaves),
		credits:  newChanges(leaves),
		oldRoots: make(hashes, 2*leaves),
		newNodes: make(hashes, 2*leaves),
	}
}

func (c *collected) verifyPacket(w *window, task int, variant mode, p *taskPlan, keys *signer, packet []byte) error {
	if len(packet) != signatureBytes+materialSize(p, len(w.tasks[task])) {
		return fmt.Errorf("task %d: incorrect packet size", task)
	}
	material := packet[signatureBytes:]
	d := packetDigest(w.scope, variant, task, material)
	for member, key := range keys.public {
		offset := member * ed25519.SignatureSize
		if !ed25519.Verify(key, d[:], packet[offset:offset+ed25519.SignatureSize]) {
			return fmt.Errorf("task %d: invalid signature", task)
		}
	}
	for _, tx := range w.tasks[task] {
		if int(binary.BigEndian.Uint16(material)) != tx.payer ||
			int(binary.BigEndian.Uint16(material[2:])) != tx.recipient {
			return fmt.Errorf("task %d: write outside the plan", task)
		}
		c.debits.put(tx.payer, binary.BigEndian.Uint64(material[4:]))
		c.credits.put(tx.recipient, binary.BigEndian.Uint64(material[12:]))
		material = material[writeBytes:]
	}
	return c.installMaterial(p, task, material)
}

func (c *collected) installMaterial(p *taskPlan, task int, material []byte) error {
	if len(material) != materialSize(p, 0) {
		return fmt.Errorf("task %d: wrong material length", task)
	}
	roots := material
	for _, pos := range p.roots {
		if int(binary.BigEndian.Uint16(material)) != pos {
			return fmt.Errorf("task %d: wrong subtree boundary", task)
		}
		copy(c.oldRoots[pos][:], material[2:])
		material = material[rootBytes:]
	}
	for _, pos := range p.nodes {
		if int(binary.BigEndian.Uint16(material)) != pos {
			return fmt.Errorf("task %d: wrong material node", task)
		}
		copy(c.newNodes[pos][:], material[2:])
		material = material[nodeBytes:]
	}
	for _, pos := range p.roots {
		if c.newNodes[pos] != digest(roots[2+digestSize:rootBytes]) {
			return fmt.Errorf("task %d: certified root differs from node material", task)
		}
		roots = roots[rootBytes:]
	}
	return nil
}

// oldRoot rebuilds the snapshot commitment from the certified boundary and
// unchanged sibling roots supplied by the local snapshot.
func (p *plan) oldRoot(pos int, old, boundary hashes) digest {
	switch bits.OnesCount32(p.owners[pos]) {
	case 0:
		return old[pos]
	case 1:
		return boundary[pos]
	default:
		left := p.oldRoot(2*pos, old, boundary)
		right := p.oldRoot(2*pos+1, old, boundary)
		return parentHash(left, right)
	}
}

// compose updates only the ancestors shared by multiple tasks.
func (p *plan) compose(pos int, installed hashes) int {
	if bits.OnesCount32(p.owners[pos]) <= 1 {
		return 0
	}
	leftCount := p.compose(2*pos, installed)
	rightCount := p.compose(2*pos+1, installed)
	installed[pos] = parentHash(installed[2*pos], installed[2*pos+1])
	return 1 + leftCount + rightCount
}

func (p *plan) oldMixedRoot(pos int, old, boundary hashes) (digest, int) {
	if p.cut[pos] {
		return boundary[pos], 0
	}
	if !p.proof[pos] {
		return old[pos], 0
	}
	left, leftCount := p.oldMixedRoot(2*pos, old, boundary)
	right, rightCount := p.oldMixedRoot(2*pos+1, old, boundary)
	return parentHash(left, right), 1 + leftCount + rightCount
}

func (p *plan) composeMixed(pos int, output *changes, installed hashes) int {
	if p.cut[pos] || !output.touched[pos] {
		return 0
	}
	leaves := len(output.values)
	if pos >= leaves {
		installed[pos] = leafHash(output.values[pos-leaves])
		return 1
	}
	left := p.composeMixed(2*pos, output, installed)
	right := p.composeMixed(2*pos+1, output, installed)
	installed[pos] = parentHash(installed[2*pos], installed[2*pos+1])
	return 1 + left + right
}
