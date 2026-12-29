//go:build upstreamv1

package main

import (
	"bytes"
	"encoding/gob"
	"time"

	"blockEmulator/chain"
	"blockEmulator/core"
	"github.com/ethereum/go-ethereum/common"
)

// The stock v1 header has no extension field. Encode the full base header
// together with the authenticated Folium disclosure in the contract control.
type rewardHeader struct {
	Base        *core.BlockHeader
	Disclosures []byte
}
type rewardBlock struct {
	Header *rewardHeader
	Body   []*core.Transaction
	Hash   []byte
}

func rewardEncode(v any) []byte {
	var b bytes.Buffer
	if e := gob.NewEncoder(&b).Encode(v); e != nil {
		panic(e)
	}
	return b.Bytes()
}
func readRewardHeader(b []byte) (uint64, []byte, common.Hash) {
	var h rewardHeader
	if e := gob.NewDecoder(bytes.NewReader(b)).Decode(&h); e != nil {
		panic(e)
	}
	return h.Base.Number, h.Disclosures, common.Hash(keccak256(b))
}
func sealRewardBlock(txs []*core.Transaction, height int, parent, state common.Hash, reveal []byte) (common.Hash, []byte, int64, int64, []byte) {
	at := time.Now()
	base := &core.BlockHeader{ParentBlockHash: parent[:], StateRoot: state[:], Number: uint64(height), Time: time.Unix(int64(height), 0), TxRoot: chain.GetTxTreeRoot(txs), Bloom: *chain.GetBloomFilter(txs)}
	hdr := &rewardHeader{base, reveal}
	hb := rewardEncode(hdr)
	id := keccak256(hb)
	body := rewardEncode(&rewardBlock{hdr, txs, id[:]})
	seal := time.Since(at).Nanoseconds()
	at = time.Now()
	var r rewardBlock
	if e := gob.NewDecoder(bytes.NewReader(body)).Decode(&r); e != nil {
		panic(e)
	}
	raw := rewardEncode(r.Header)
	check := keccak256(raw)
	if !bytes.Equal(check[:], r.Hash) || !bytes.Equal(r.Header.Base.ParentBlockHash, parent[:]) || !bytes.Equal(r.Header.Base.StateRoot, state[:]) || !bytes.Equal(r.Header.Base.TxRoot, chain.GetTxTreeRoot(r.Body)) || !bytes.Equal(r.Header.Disclosures, reveal) {
		panic("invalid disclosed Folium block")
	}
	return common.Hash(id), body, seal, time.Since(at).Nanoseconds(), hb
}
