package main

import (
	"bytes"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/trie"
)

// Exercise extension and leaf roots, empty owners and the inline/hash boundary.
func TestFoliumPrefixRootEqualsWholeTrie(t *testing.T) {
	for _, count := range []int{1, 3, 10, 16} {
		for _, size := range []int{1, 32, 64} {
			db := trie.NewDatabase(rawdb.NewMemoryDatabase())
			whole := trie.NewEmpty(db)
			parts := make([]*trie.Trie, count)
			for i := range parts {
				parts[i] = trie.NewEmpty(db)
			}
			keys := [][]byte{{0x0a, 0x32}, {0x0a, 0x39}, {0x92, 0x21}, {0xe3, 0x07}, {0x97, 0x08}, {0xf4, 0x10}}
			for i := 0; i <= len(keys); i++ {
				if i > 0 {
					k := keys[i-1]
					v := bytes.Repeat([]byte{byte(i)}, size)
					if e := whole.Update(k, v); e != nil {
						t.Fatal(e)
					}
					if e := parts[foliumRange(int(k[0]>>4), count)].Update(k, v); e != nil {
						t.Fatal(e)
					}
				}
				roots := make([]common.Hash, count)
				blobs := make([][]byte, count)
				for g, part := range parts {
					roots[g] = part.Hash()
					blobs[g] = []byte{0x80}
					if roots[g] != crypto.Keccak256Hash(blobs[g]) {
						proof := rawdb.NewMemoryDatabase()
						if e := part.Prove(keys[0], 0, proof); e != nil {
							t.Fatal(e)
						}
						var e error
						blobs[g], e = proof.Get(roots[g][:])
						if e != nil {
							t.Fatal(e)
						}
					}
				}
				got, e := foliumPrefixRoot(roots, blobs)
				if e != nil || got != whole.Hash() {
					t.Fatalf("%d owners, %d keys, %d-byte leaves: got %x, want %x, error %v", count, i, size, got, whole.Hash(), e)
				}
			}
		}
	}
}

func TestFoliumTrainedIntervalsShareAuthenticatedBranches(t *testing.T) {
	plan := foliumRangePlan{Cuts: []int{0x07, 0x0b}}
	whole := trie.NewEmpty(trie.NewDatabase(rawdb.NewMemoryDatabase()))
	parts := make([]*trie.Trie, 3)
	for g := range parts {
		parts[g] = trie.NewEmpty(trie.NewDatabase(rawdb.NewMemoryDatabase()))
	}
	keys := [][]byte{{0x05, 0x22}, {0x08, 0x31}, {0x0a, 0x14}, {0x09, 0xaa}, {0x0c, 0xb0}, {0xb1, 0xf1}}
	for _, k := range keys {
		value := bytes.Repeat(k, 38)
		if e := whole.Update(k, value); e != nil {
			t.Fatal(e)
		}
		if e := parts[plan.owner(int(k[0]))].Update(k, value); e != nil {
			t.Fatal(e)
		}
		var roots []common.Hash
		var blobs [][]byte
		var frontiers []map[common.Hash][]byte
		for _, tree := range parts {
			root := tree.Hash()
			blob := []byte{0x80}
			top := map[common.Hash][]byte{}
			if root != crypto.Keccak256Hash(blob) {
				proof := rawdb.NewMemoryDatabase()
				for _, key := range keys {
					if e := tree.Prove(key, 0, proof); e != nil {
						t.Fatal(e)
					}
				}
				var err error
				blob, err = proof.Get(root[:])
				if err != nil {
					t.Fatal(err)
				}
				err = plan.frontier(blob, func(h common.Hash) ([]byte, error) { return proof.Get(h[:]) }, func(h, v []byte) error { top[common.BytesToHash(h)] = v; return nil })
				if err != nil {
					t.Fatal(err)
				}
			}
			roots = append(roots, root)
			blobs = append(blobs, blob)
			frontiers = append(frontiers, top)
		}
		got, err := plan.merge(roots, blobs, frontiers)
		if err != nil || got != whole.Hash() {
			t.Fatalf("merge after %x = %x, want %x: %v", k, got, whole.Hash(), err)
		}
	}
}
