//go:build ignore

// Benchmark the three synchronous v1 chain writes independently of any protocol.
package main

import (
	"blockEmulator/core"
	"blockEmulator/params"
	"blockEmulator/storage"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

func main() {
	out := os.Args[1]
	temp, err := os.MkdirTemp("", "v1-chain-service-")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(temp)
	params.DatabaseWrite_path = temp + string(os.PathSeparator)
	var stores [4]*storage.Storage
	for i := range stores {
		stores[i] = storage.NewStorage(filepath.Join(temp, fmt.Sprint(i)), nil)
		defer stores[i].DataBase.Close()
	}
	type sample struct {
		PayloadBytes int
		Bytes        int
		Nodes        [4]int64
	}
	sizes := [...]int{1 << 10, 4 << 10, 16 << 10, 64 << 10, 256 << 10, 1 << 20, 2 << 20, 4 << 20, 8 << 20}
	var rows []sample
	seq := 0
	for pass := 0; pass < 18; pass++ {
		for j := range sizes {
			size := sizes[(pass+j)%len(sizes)]
			seq++
			id := make([]byte, 32)
			binary.BigEndian.PutUint64(id, uint64(seq))
			header := &core.BlockHeader{Number: uint64(seq), Time: time.Unix(int64(seq), 0), StateRoot: id, ParentBlockHash: id, TxRoot: id}
			block := core.NewBlock(header, []*core.Transaction{{Signature: make([]byte, size)}})
			block.Hash = id
			row := sample{PayloadBytes: size, Bytes: len(block.Encode())}
			var wg sync.WaitGroup
			for i := range stores {
				wg.Add(1)
				go func(node int) {
					defer wg.Done()
					at := time.Now()
					stores[node].AddBlock(block)
					row.Nodes[node] = time.Since(at).Nanoseconds()
				}(i)
			}
			wg.Wait()
			if pass > 1 {
				rows = append(rows, row)
			}
		}
	}
	data, err := json.Marshal(rows)
	if err != nil {
		panic(err)
	}
	if err = os.WriteFile(out, data, 0644); err != nil {
		panic(err)
	}
}
