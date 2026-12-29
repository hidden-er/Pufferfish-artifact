package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"
)

type archiveSample struct {
	Bytes int
	Nodes [storeReplicas]int64
}

var archiveService []nativeStorePoint

func sampleLocalArchives(out string) error {
	dir, e := os.MkdirTemp("", "archive-sweep-")
	if e != nil {
		return e
	}
	defer os.RemoveAll(dir)
	var stores [storeReplicas]string
	for i := range stores {
		stores[i] = filepath.Join(dir, fmt.Sprint(i))
		if e = os.MkdirAll(stores[i], 0700); e != nil {
			return e
		}
	}
	rng := rand.New(rand.NewSource(7163))
	sizes := []int{1024, 4096, 16384, 65536, 262144, 1048576, 2097152, 4194304}
	var rows []archiveSample
	for pass := 0; pass < 14; pass++ {
		for j := range sizes {
			size := sizes[(pass+j)%len(sizes)]
			data := make([]byte, size)
			_, _ = rng.Read(data)
			height := uint64(pass*len(sizes) + j + 1)
			row := archiveSample{Bytes: size}
			var errors [storeReplicas]error
			var group sync.WaitGroup
			for i := range stores {
				group.Add(1)
				go func(i int) {
					defer group.Done()
					start := time.Now()
					errors[i] = nativeWrite(stores[i], height, NativeEntry{Height: height, Data: data, Commit: NativeAck{Height: height, Node: i}})
					row.Nodes[i] = time.Since(start).Nanoseconds()
				}(i)
			}
			group.Wait()
			for _, err := range errors {
				if err != nil {
					return err
				}
			}
			if pass >= 2 {
				rows = append(rows, row)
			}
		}
	}
	body, e := json.Marshal(rows)
	if e != nil {
		return e
	}
	return os.WriteFile(out, body, 0644)
}

func loadArchiveCurve(file string) error {
	var samples []archiveSample
	if e := readJSON(file, &samples, true); e != nil {
		return e
	}
	groups := map[int][]int64{}
	for _, s := range samples {
		groups[s.Bytes] = append(groups[s.Bytes], s.Nodes[:]...)
	}
	var sizes []int
	for k := range groups {
		sizes = append(sizes, k)
	}
	slices.Sort(sizes)
	if len(sizes) < 2 {
		return fmt.Errorf("incomplete archive service curve")
	}
	archiveService = nil
	for _, k := range sizes {
		xs := groups[k]
		slices.Sort(xs)
		if xs[0] <= 0 || len(xs) < storeReplicas {
			return fmt.Errorf("invalid archive sample")
		}
		archiveService = append(archiveService, nativeStorePoint{k, int64(loadQ(xs, .5))})
	}
	return nil
}

func foliumArchivePayload(in *loadInput, ids []int, b *foliumBlock, data []byte) {
	transactions := make([]HistoricalTransfer, len(ids))
	for j, id := range ids {
		t := in.tx[id]
		transactions[j] = HistoricalTransfer{From: hex.EncodeToString(foliumAddress(in.addresses[t.from])), To: hex.EncodeToString(foliumAddress(in.addresses[t.to])), Index: uint64(id), Nonce: t.nonce, Value: t.amount.Bytes()}
	}
	at := time.Now()
	bodyID := keccak256(data)
	if bodyID == (digest{}) {
		panic("empty content identifier")
	}
	raw, e := json.Marshal(struct {
		Root, Block []byte
		Txs         []HistoricalTransfer
	}{b.State[:], data, transactions})
	if e != nil {
		panic(e)
	}
	b.ArchiveBytes = len(raw) + 1
	b.ArchivePackNS = time.Since(at).Nanoseconds()
}
