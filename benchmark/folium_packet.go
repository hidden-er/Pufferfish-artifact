package main

import (
	"bytes"
	"crypto/ed25519"
	"fmt"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/ethdb/memorydb"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/ethereum/go-ethereum/trie"
)

// The receiver reconstructs its proof database exclusively from the signed reply.
type foliumResultPacket struct {
	First, Group  uint64
	Parent, Root  common.Hash
	Receipts      []foliumReceipt
	Leaves, Nodes []historicalLeaf
}

func decodeFoliumPacket(wire []byte, key ed25519.PublicKey) (foliumResultPacket, error) {
	var packet foliumResultPacket
	end := len(wire) - ed25519.SignatureSize
	if end <= 0 || !ed25519.Verify(key, crypto.Keccak256(wire[:end]), wire[end:]) {
		return packet, fmt.Errorf("invalid follower signature")
	}
	err := rlp.DecodeBytes(wire[:end], &packet)
	return packet, err
}

func verifyFoliumPacket(wire []byte, signer ed25519.PublicKey, first, group int, parent common.Hash,
	wantIDs []common.Hash, wantKeys map[string]bool) (common.Hash, []byte, error) {
	p, err := decodeFoliumPacket(wire, signer)
	if err != nil {
		return common.Hash{}, nil, err
	}
	if p.First != uint64(first) || p.Group != uint64(group) || p.Parent != parent ||
		len(p.Receipts) != len(wantIDs) || len(p.Leaves) != len(wantKeys) {
		return common.Hash{}, nil, fmt.Errorf("wrong scope, parent or coverage")
	}
	for i, r := range p.Receipts {
		if !r.Success || r.Hash != wantIDs[i] {
			return common.Hash{}, nil, fmt.Errorf("unmatched receipt")
		}
	}
	proof := memorydb.New()
	for _, node := range p.Nodes {
		if !bytes.Equal(crypto.Keccak256(node.Value), node.Key) {
			return common.Hash{}, nil, fmt.Errorf("invalid proof node")
		}
		if err := proof.Put(node.Key, node.Value); err != nil {
			return common.Hash{}, nil, err
		}
	}
	for _, leaf := range p.Leaves {
		k := string(leaf.Key)
		got, err := trie.VerifyProof(p.Root, leaf.Key, proof)
		if !wantKeys[k] || err != nil || len(got) == 0 || !bytes.Equal(crypto.Keccak256(got), leaf.Value) {
			return common.Hash{}, nil, fmt.Errorf("invalid authenticated leaf or duplicate key")
		}
		delete(wantKeys, k)
	}
	blob, err := proof.Get(p.Root[:])
	return p.Root, blob, err
}
