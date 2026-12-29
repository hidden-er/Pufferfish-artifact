//go:build upstreamv1

package main

import (
	"blockEmulator/chain"
	"blockEmulator/core"
	"blockEmulator/message"
	"bytes"
	"encoding/gob"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/ethereum/go-ethereum/common"
)

// Compile directly against the pinned v1 checkout. The transaction batch and
// ordering request use the same codecs in all three adapters.
func init() {
	newWireCodec = func(in *loadInput) *loadWireCodec {
		transfers := make([]*core.Transaction, len(in.tx))
		for id, t := range in.tx {
			transfers[id] = core.NewTransaction(hex.EncodeToString(foliumAddress(in.addresses[t.from])), hex.EncodeToString(foliumAddress(in.addresses[t.to])), t.amount, t.nonce, time.Unix(0, int64(id+1)))
		}
		get := func(ids []int) []*core.Transaction {
			out := make([]*core.Transaction, len(ids))
			for j, id := range ids {
				out[j] = transfers[id]
			}
			return out
		}
		return &loadWireCodec{
			readRewardHeader: readRewardHeader,
			sealReward: func(ids []int, height int, parent, state common.Hash, reveal []byte) (common.Hash, []byte, int64, int64, []byte) {
				return sealRewardBlock(get(ids), height, parent, state, reveal)
			},
			txID: func(id int) []byte { return transfers[id].TxHash },
			batchBytes: func(ids []int) int {
				var b bytes.Buffer
				if err := gob.NewEncoder(&b).Encode(get(ids)); err != nil {
					panic(err)
				}
				return b.Len()
			},
			seal: func(ids []int, height int, parent, state common.Hash) (common.Hash, []byte, int64, int64) {
				txs := get(ids)
				at := time.Now()
				header := &core.BlockHeader{ParentBlockHash: parent[:], StateRoot: state[:], Number: uint64(height), Time: time.Unix(int64(height), 0), TxRoot: chain.GetTxTreeRoot(txs), Bloom: *chain.GetBloomFilter(txs)}
				block := core.NewBlock(header, txs)
				headerBytes := header.Encode()
				h := keccak256(headerBytes)
				block.Hash = h[:]
				body := block.Encode()
				sealNS := time.Since(at).Nanoseconds()
				at = time.Now()
				decoded := core.DecodeB(body)
				verifyHeader := decoded.Header.Encode()
				verified := keccak256(verifyHeader)
				if !bytes.Equal(decoded.Hash, verified[:]) || !bytes.Equal(decoded.Header.ParentBlockHash, parent[:]) || !bytes.Equal(decoded.Header.TxRoot, chain.GetTxTreeRoot(decoded.Body)) || !bytes.Equal(decoded.Header.StateRoot, state[:]) {
					panic("invalid v1 block")
				}
				return common.Hash(h), body, sealNS, time.Since(at).Nanoseconds()
			},
		}
	}
	proposalFrame = func(size, slot int) (int, int64, int64) {
		at := time.Now()
		req := message.Request{RequestType: message.BlockRequest, ReqTime: time.Unix(int64(slot), 0)}
		req.Msg.Content = make([]byte, size)
		raw, err := json.Marshal(req)
		if err != nil {
			panic(err)
		}
		h := keccak256(raw)
		pp := message.PrePrepare{RequestMsg: &req, Digest: h[:], SeqID: uint64(slot)}
		msg, err := json.Marshal(pp)
		if err != nil {
			panic(err)
		}
		wire := message.MergeMessage(message.CPrePrepare, msg)
		sealNS := time.Since(at).Nanoseconds()
		at = time.Now()
		kind, body := message.SplitMessage(wire)
		var recv message.PrePrepare
		if kind != message.CPrePrepare || json.Unmarshal(body, &recv) != nil || recv.RequestMsg == nil || recv.SeqID != pp.SeqID {
			panic("invalid v1 proposal")
		}
		raw, err = json.Marshal(recv.RequestMsg)
		if err != nil {
			panic(err)
		}
		v := keccak256(raw)
		if !bytes.Equal(v[:], recv.Digest) {
			panic("wrong v1 request digest")
		}
		// v1 writes the merged message followed by its TCP newline delimiter.
		return len(wire) + 1, sealNS, time.Since(at).Nanoseconds()
	}
}
