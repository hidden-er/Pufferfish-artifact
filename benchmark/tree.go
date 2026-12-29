package main

import (
	"encoding/binary"
	"math/bits"
	"slices"

	"github.com/ethereum/go-ethereum/crypto"
)

// Positions in result packets use 16 bits, including the leaf-level offset.
const (
	maxHeight            = 15
	digestSize           = 32
	leafHashInputBytes   = 9
	parentHashInputBytes = 65
)

type digest [digestSize]byte
type hashes []digest

func keccak256(data []byte) digest { return digest(crypto.Keccak256Hash(data)) }

type tree struct {
	values []uint64
	nodes  hashes
}

func emptyTree(leaves int) tree {
	return tree{values: make([]uint64, leaves), nodes: make(hashes, 2*leaves)}
}

func (t *tree) copyFrom(old *tree) {
	copy(t.values, old.values)
	copy(t.nodes, old.nodes)
}

func (t *tree) equal(other *tree) bool {
	return slices.Equal(t.values, other.values) && slices.Equal(t.nodes, other.nodes)
}

func leafHash(value uint64) digest {
	var input [leafHashInputBytes]byte
	binary.BigEndian.PutUint64(input[1:], value)
	return keccak256(input[:])
}

func parentHash(left, right digest) digest {
	var input [parentHashInputBytes]byte
	input[0] = 1
	copy(input[1:33], left[:])
	copy(input[33:], right[:])
	return keccak256(input[:])
}

func treeFromValues(values []uint64) tree {
	leaves := len(values)
	t := emptyTree(leaves)
	copy(t.values, values)
	for i, value := range values {
		t.nodes[leaves+i] = leafHash(value)
	}
	for pos := leaves - 1; pos > 0; pos-- {
		t.nodes[pos] = parentHash(t.nodes[2*pos], t.nodes[2*pos+1])
	}
	return t
}

type opening struct {
	value    uint64
	siblings [maxHeight]digest
}

func (t *tree) open(index int) opening {
	proof := opening{value: t.values[index]}
	pos := len(t.values) + index
	for i := 0; pos > 1; i++ {
		proof.siblings[i] = t.nodes[pos^1]
		pos /= 2
	}
	return proof
}

func (p opening) verify(index, leaves int, root digest, view hashes) bool {
	pos := leaves + index
	current := leafHash(p.value)
	for _, sibling := range p.siblings[:bits.Len(uint(leaves))-1] {
		if view != nil {
			view[pos], view[pos^1] = current, sibling
		}
		if pos%2 == 0 {
			current = parentHash(current, sibling)
		} else {
			current = parentHash(sibling, current)
		}
		pos /= 2
	}
	if view != nil {
		view[1] = current
	}
	return current == root
}

type changes struct {
	values  []uint64
	touched []bool
}

func newChanges(leaves int) changes {
	return changes{values: make([]uint64, leaves), touched: make([]bool, 2*leaves)}
}

func (c *changes) put(index int, value uint64) {
	c.values[index] = value
	for pos := len(c.values) + index; pos > 0 && !c.touched[pos]; pos /= 2 {
		c.touched[pos] = true
	}
}

// rebuild computes each touched node once and reads all other nodes from old.
func (c *changes) rebuild(pos int, old, next hashes) (digest, int) {
	if !c.touched[pos] {
		return old[pos], 0
	}
	if pos >= len(c.values) {
		next[pos] = leafHash(c.values[pos-len(c.values)])
		return next[pos], 1
	}
	left, leftCount := c.rebuild(2*pos, old, next)
	right, rightCount := c.rebuild(2*pos+1, old, next)
	next[pos] = parentHash(left, right)
	return next[pos], leftCount + rightCount + 1
}
