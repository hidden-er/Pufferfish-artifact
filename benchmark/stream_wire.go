package main

import "github.com/ethereum/go-ethereum/common"

type loadWireCodec struct {
	sealReward       func([]int, int, common.Hash, common.Hash, []byte) (common.Hash, []byte, int64, int64, []byte)
	readRewardHeader func([]byte) (uint64, []byte, common.Hash)
	txID             func(int) []byte
	batchBytes       func([]int) int
	seal             func([]int, int, common.Hash, common.Hash) (common.Hash, []byte, int64, int64)
}

var newWireCodec func(*loadInput) *loadWireCodec
var proposalFrame func(int, int) (int, int64, int64)

type nativeStoreObservation struct {
	Bytes int
	Nodes [orderReplicas]int64
}
type nativeStorePoint struct {
	Bytes int
	NS    int64
}

var chainService []nativeStorePoint

func chainAppendNS(size int) int64 {
	return sampledStoreNS(chainService, size)
}
func sampledStoreNS(curve []nativeStorePoint, size int) int64 {
	for i, p := range curve {
		if size <= p.Bytes {
			if i == 0 {
				return p.NS
			}
			previous := curve[i-1]
			return previous.NS + int64(size-previous.Bytes)*(p.NS-previous.NS)/int64(p.Bytes-previous.Bytes)
		}
	}
	return curve[len(curve)-1].NS
}
