// Assemble the canonical MPT from follower-owned ranges of first nibbles.
// Each node is supplied by the same authenticated proof used to verify writes.
package main

import (
	"bytes"
	"fmt"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/rlp"
)

func foliumRange(nibble, followers int) int { return nibble * followers / 16 }

// A short root contains its entire compressed path. Move the leading nibble
// into the parent branch and use the native inline/hash reference convention.
func splitFoliumShort(node []rlp.RawValue) (int, rlp.RawValue, error) {
	return shortFoliumChild(node, nil)
}
func shortFoliumChild(node []rlp.RawValue, virtual map[common.Hash][]byte) (int, rlp.RawValue, error) {
	var compact []byte
	if err := rlp.DecodeBytes(node[0], &compact); err != nil || len(compact) == 0 || compact[0]>>4 > 3 {
		return 0, nil, fmt.Errorf("invalid compact root path")
	}
	leaf := compact[0] & 0x20
	var nibble int
	var rest []byte
	if compact[0]&0x10 != 0 {
		nibble = int(compact[0] & 15)
		if leaf == 0 && len(compact) == 1 {
			return nibble, node[1], nil
		}
		rest = append([]byte{leaf}, compact[1:]...)
	} else {
		if len(compact) < 2 || compact[0]&15 != 0 {
			return 0, nil, fmt.Errorf("empty first nibble")
		}
		nibble = int(compact[1] >> 4)
		rest = append([]byte{leaf | 0x10 | compact[1]&15}, compact[2:]...)
	}
	path, err := rlp.EncodeToBytes(rest)
	if err != nil {
		return 0, nil, err
	}
	child, err := rlp.EncodeToBytes([]rlp.RawValue{path, node[1]})
	if err != nil {
		return 0, nil, err
	}
	if len(child) < 32 {
		return nibble, child, nil
	}
	id := crypto.Keccak256Hash(child)
	if virtual != nil {
		virtual[id] = child
	}
	ref, err := rlp.EncodeToBytes(id[:])
	return nibble, ref, err
}

func foliumPrefixRoot(roots []common.Hash, encodings [][]byte) (common.Hash, error) {
	if len(roots) == 0 || len(roots) > 16 || len(roots) != len(encodings) {
		return common.Hash{}, fmt.Errorf("inconsistent follower roots")
	}
	empty := rlp.RawValue{0x80}
	branch := make([]rlp.RawValue, 17)
	for i := range branch {
		branch[i] = empty
	}
	count := 0
	single := crypto.Keccak256Hash(empty)
	for g, root := range roots {
		blob := encodings[g]
		if crypto.Keccak256Hash(blob) != root {
			return common.Hash{}, fmt.Errorf("follower %d root node mismatch", g)
		}
		if bytes.Equal(blob, empty) {
			continue
		}
		count++
		single = root
		var node []rlp.RawValue
		if err := rlp.DecodeBytes(blob, &node); err != nil {
			return common.Hash{}, err
		}
		switch len(node) {
		case 17:
			if !bytes.Equal(node[16], empty) {
				return common.Hash{}, fmt.Errorf("unexpected value at root")
			}
			for i, child := range node[:16] {
				if bytes.Equal(child, empty) {
					continue
				}
				if foliumRange(i, len(roots)) != g {
					return common.Hash{}, fmt.Errorf("follower %d exceeds assigned range", g)
				}
				branch[i] = child
			}
		case 2:
			i, child, err := splitFoliumShort(node)
			if err != nil {
				return common.Hash{}, err
			}
			if foliumRange(i, len(roots)) != g {
				return common.Hash{}, fmt.Errorf("short root outside assigned range")
			}
			branch[i] = child
		default:
			return common.Hash{}, fmt.Errorf("invalid root node")
		}
	}
	if count <= 1 {
		return single, nil
	}
	data, err := rlp.EncodeToBytes(branch)
	return crypto.Keccak256Hash(data), err
}
