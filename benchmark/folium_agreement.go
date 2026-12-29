package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/gob"
	"fmt"
	"math/big"
	"net/rpc"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/ethdb/memorydb"
	"github.com/ethereum/go-ethereum/trie"
)

// The coordinator accepts one signed settlement result for each assigned
// transaction and an authenticated value for each distinct affected account.
// Both legs commit to the same original transfer and the observed amount.
func checkHistoricalAnswer(a HistoricalAnswer, jobs []HistoricalTransfer, owners map[string]int, key ed25519.PublicKey, height uint64, group int, parent common.Hash) ([]byte, error) {
	if a.Height != height || a.Group != uint64(group) || a.Parent != parent || len(a.Hashes) != len(jobs) || !ed25519.Verify(key, a.signed(), a.Signature) {
		return nil, fmt.Errorf("invalid signed follower result")
	}
	db := memorydb.New()
	for _, node := range a.Proof {
		if !bytes.Equal(crypto.Keccak256(node.Value), node.Key) {
			return nil, fmt.Errorf("wrong proof node hash")
		}
		if e := db.Put(node.Key, node.Value); e != nil {
			return nil, e
		}
	}
	changed := map[string]bool{}
	for i, tx := range jobs {
		if a.Hashes[i] != historicalOutcome(tx, new(big.Int).SetBytes(tx.Value), true) {
			return nil, fmt.Errorf("unmatched settlement for transaction %d", tx.Index)
		}
		for _, name := range []string{tx.From, tx.To} {
			if g, ok := owners[name]; ok && g == group {
				changed[string(historicalKey(name))] = true
			}
		}
	}
	for _, leaf := range a.Leaves {
		value, e := trie.VerifyProof(a.Root, leaf.Key, db)
		if !changed[string(leaf.Key)] || e != nil || len(value) == 0 || !bytes.Equal(crypto.Keccak256(value), leaf.Value) {
			return nil, fmt.Errorf("wrong authenticated account")
		}
		delete(changed, string(leaf.Key))
	}
	if len(changed) != 0 {
		return nil, fmt.Errorf("incomplete account proof")
	}
	return db.Get(a.Root[:])
}

// net/rpc uses one gob stream for its header and body. Each worker RPC in the
// deployment opens a fresh connection, so its type descriptors are on the wire.
func foliumRPCFrame(body any, response bool) []byte {
	var b bytes.Buffer
	enc := gob.NewEncoder(&b)
	var header any = rpc.Request{ServiceMethod: "Follower.Apply"}
	if response {
		header = rpc.Response{ServiceMethod: "Follower.Apply"}
	}
	if e := enc.Encode(header); e != nil {
		panic(e)
	}
	if e := enc.Encode(body); e != nil {
		panic(e)
	}
	return b.Bytes()
}
func decodeFoliumRPC(frame []byte, body any, response bool) error {
	dec := gob.NewDecoder(bytes.NewReader(frame))
	var method string
	if response {
		var h rpc.Response
		if e := dec.Decode(&h); e != nil {
			return e
		}
		method = h.ServiceMethod
	} else {
		var h rpc.Request
		if e := dec.Decode(&h); e != nil {
			return e
		}
		method = h.ServiceMethod
	}
	if method != "Follower.Apply" {
		return fmt.Errorf("wrong RPC method")
	}
	return dec.Decode(body)
}
