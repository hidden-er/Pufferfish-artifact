package main

import (
	"encoding/binary"
	"fmt"
	"math/big"
	"sort"
)

// Both parties derive sibling positions from the sorted keys. The wire carries
// only the values and one digest per uncovered branch, all in canonical order.
func proofFrontier(keys []int, leaves int, visit func(int, bool, bool)) {
	level := make([]int, len(keys))
	for i, k := range keys {
		level[i] = leaves + k
	}
	for len(level) > 0 && level[0] > 1 {
		out := 0
		for i := 0; i < len(level); {
			pos := level[i]
			i++
			left, right := pos%2 == 0, pos%2 != 0
			if left && i < len(level) && level[i] == pos+1 {
				right = true
				i++
			}
			visit(pos/2, left, right)
			level[out] = pos / 2
			out++
		}
		level = level[:out]
	}
}

func snapshotBundle(v *loadLedger, requested map[int]bool) ([]int, []byte) {
	keys := make([]int, 0, len(requested))
	for k := range requested {
		keys = append(keys, k)
	}
	sort.Ints(keys)
	var buf []byte
	for _, k := range keys {
		a := v.accounts[k]
		b := a.balance.Bytes()
		buf = binary.BigEndian.AppendUint32(buf, uint32(k))
		buf = binary.BigEndian.AppendUint64(buf, a.nonce)
		buf = binary.BigEndian.AppendUint16(buf, uint16(len(b)))
		buf = append(buf, b...)
	}
	proofFrontier(keys, v.leaves, func(p int, l, r bool) {
		if !l {
			buf = append(buf, v.nodes[p*2][:]...)
		}
		if !r {
			buf = append(buf, v.nodes[p*2+1][:]...)
		}
	})
	return keys, buf
}

func readSnapshotBundle(keys []int, data []byte, leaves int, root digest) (map[int]loadAccount, map[int]digest, error) {
	vals := make(map[int]loadAccount, len(keys))
	nodes := make(map[int]digest)
	for i, k := range keys {
		if k < 0 || k >= leaves || i > 0 && keys[i-1] >= k || len(data) < 14 || int(binary.BigEndian.Uint32(data)) != k {
			return nil, nil, fmt.Errorf("unexpected opening key")
		}
		n := int(binary.BigEndian.Uint16(data[12:]))
		if len(data) < 14+n {
			return nil, nil, fmt.Errorf("short account")
		}
		a := loadAccount{new(big.Int).SetBytes(data[14 : 14+n]), binary.BigEndian.Uint64(data[4:])}
		vals[k] = a
		nodes[k+leaves] = loadLeaf(k, a)
		data = data[14+n:]
	}
	valid := true
	proofFrontier(keys, leaves, func(p int, l, r bool) {
		for j, present := range []bool{l, r} {
			if present {
				continue
			}
			if len(data) < 32 {
				valid = false
				return
			}
			nodes[2*p+j] = digest(data[:32])
			data = data[32:]
		}
		nodes[p] = parentHash(nodes[2*p], nodes[2*p+1])
	})
	if !valid || len(data) > 0 || len(keys) > 0 && nodes[1] != root {
		return nil, nil, fmt.Errorf("invalid common snapshot proof")
	}
	return vals, nodes, nil
}

// Material contains every changed node inside the selected subtrees. All
// untouched children must be in the authenticated snapshot frontier.
func taskNodes(plan taskPlan, values map[int]loadAccount, old map[int]digest, leaves int) map[int]digest {
	nodes := make(map[int]digest, len(plan.nodes))
	child := func(pos int) digest {
		if v, ok := nodes[pos]; ok {
			return v
		}
		v, ok := old[pos]
		if !ok {
			panic("missing authenticated subtree boundary")
		}
		return v
	}
	// The certified plan stores positions in ascending heap order.
	for i := len(plan.nodes) - 1; i >= 0; i-- {
		pos := plan.nodes[i]
		if pos >= leaves {
			a, ok := values[pos-leaves]
			if !ok {
				panic("missing delegated value")
			}
			nodes[pos] = loadLeaf(pos-leaves, a)
		} else {
			nodes[pos] = parentHash(child(2*pos), child(2*pos+1))
		}
	}
	return nodes
}

// A voter authenticates each delegated old root, each remaining changed leaf
// hash, and the unchanged frontier. A covered subtree is never opened below
// its root. Positions and traversal order are determined by the agreed plan.
type rootFrontier struct {
	stops []int
	joins []int
}

func newRootFrontier(leaves int, changed map[int]bool, cuts map[int]bool) rootFrontier {
	dirty := make(map[int]bool)
	for k := range changed {
		for pos := leaves + k; pos > 0 && !dirty[pos]; pos /= 2 {
			dirty[pos] = true
		}
	}
	var f rootFrontier
	var visit func(int)
	visit = func(pos int) {
		if !dirty[pos] || cuts[pos] || pos >= leaves {
			f.stops = append(f.stops, pos)
			return
		}
		visit(2 * pos)
		visit(2*pos + 1)
		f.joins = append(f.joins, pos)
	}
	visit(1)
	return f
}

func (f rootFrontier) encode(v *loadLedger) []byte {
	b := make([]byte, 0, 32*len(f.stops))
	for _, pos := range f.stops {
		b = append(b, v.nodes[pos][:]...)
	}
	return b
}

func (f rootFrontier) verify(wire []byte, root digest) (map[int]digest, error) {
	if len(wire) != 32*len(f.stops) {
		return nil, fmt.Errorf("wrong root proof length")
	}
	nodes := make(map[int]digest, len(f.stops)+len(f.joins))
	for i, pos := range f.stops {
		nodes[pos] = digest(wire[32*i : 32*i+32])
	}
	for _, pos := range f.joins {
		nodes[pos] = parentHash(nodes[2*pos], nodes[2*pos+1])
	}
	if nodes[1] != root {
		return nil, fmt.Errorf("wrong old root in boundary proof")
	}
	return nodes, nil
}
