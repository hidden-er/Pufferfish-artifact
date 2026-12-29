package main

import (
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/trie"
)

// Sample the deployment's actual RPC, persistent worker and receiving code. Only
// the wall-clock network wait is replaced by the event scheduler in this run.
func samplePhysicalFolium(in *loadInput, c loadConfig, n int, ident string) (*foliumTrace, error) {
	dir, e := os.MkdirTemp("", "folium-rpc-")
	if e != nil {
		return nil, e
	}
	defer os.RemoveAll(dir)
	keys := makeSimKeys()
	workers := make([]HistoricalWorker, n)
	groups := make(map[string]int, len(in.addresses))
	names := make([]string, len(in.addresses))
	for i, name := range in.addresses {
		names[i] = hex.EncodeToString(foliumAddress(name))
		groups[names[i]] = foliumOwner(in, i, n)
	}
	roots, rootsData := make([]common.Hash, n), make([][]byte, n)
	for g := range workers {
		disk, err := rawdb.NewLevelDBDatabase(filepath.Join(dir, fmt.Sprint(g)), 16, 16, "folium/", false)
		if err != nil {
			return nil, err
		}
		defer disk.Close()
		w := &workers[g]
		w.directory, w.causal, w.group, w.owners, w.keys = dir, true, g, groups, keys
		w.rangePlan = in.rangePlan
		w.state = foliumStore{disk: disk, nodes: trie.NewDatabase(disk)}
		w.state.state = trie.NewEmpty(w.state.nodes)
	}
	// Replay the same updates in a complete trie outside the measured stages,
	// for fixed as well as activity-based range boundaries.
	db := rawdb.NewMemoryDatabase()
	defer db.Close()
	oracle := foliumStore{disk: db, nodes: trie.NewDatabase(db)}
	oracle.state = trie.NewEmpty(oracle.nodes)
	frontierProofs := make([]map[common.Hash][]byte, n)
	for i, a := range in.opening {
		if e := oracle.put(historicalKey(names[i]), foliumAccount{Nonce: a.nonce, Balance: a.balance}); e != nil {
			return nil, e
		}
		worker := &workers[groups[names[i]]]
		if e := worker.state.put(historicalKey(names[i]), foliumAccount{Nonce: a.nonce, Balance: a.balance}); e != nil {
			return nil, e
		}
	}
	for g := range workers {
		f := &workers[g].state
		if e = f.commit(); e != nil {
			return nil, e
		}
		roots[g] = f.root
		rootsData[g] = []byte{0x80}
		if f.root != crypto.Keccak256Hash(rootsData[g]) {
			rootsData[g], e = f.nodes.Node(f.root)
			if e != nil {
				return nil, e
			}
		}
		if in.rangePlan != nil {
			table := map[common.Hash][]byte{}
			frontierProofs[g] = table
			if e := in.rangePlan.frontier(rootsData[g], f.nodes.Node, func(h, v []byte) error { table[common.BytesToHash(h)] = v; return nil }); e != nil {
				return nil, e
			}
		}
	}
	ref := append([]loadAccount(nil), in.opening...)
	out := &foliumTrace{Version: "native-worker-rpc-v1", Input: ident, Batch: c.Batch, Followers: n, Coverage: "all"}
	for first := 0; first < len(in.tx); first += c.Batch {
		b := foliumBlock{Lanes: make([]foliumLaneSample, n)}
		height := uint64(len(out.Blocks) + 1)
		stop := min(len(in.tx), first+c.Batch)
		at := time.Now()
		jobs := make([][]HistoricalTransfer, n)
		remaining := make([]int, stop-first)
		for i := first; i < stop; i++ {
			tx := in.tx[i]
			a, z := groups[names[tx.from]], groups[names[tx.to]]
			t := HistoricalTransfer{From: names[tx.from], To: names[tx.to], Value: tx.amount.Bytes(), Index: uint64(i), Nonce: tx.nonce}
			jobs[a] = append(jobs[a], t)
			remaining[i-first]++
			if a != z {
				jobs[z] = append(jobs[z], t)
				remaining[i-first]++
			}
			b.Lanes[a].AccountWrites++
			b.Lanes[z].AccountWrites++
		}
		requests := make([][]byte, n)
		for g, list := range jobs {
			if len(list) > 0 {
				job := HistoricalJob{roots[g], height, list}
				if c.FoliumContract {
					l := openFoliumLock(height, g)
					b.Lanes[g].contract = l
					requests[g] = foliumRPCFrame(foliumContractJob{job, l.terms}, false)
					b.disclosures = binary.BigEndian.AppendUint16(b.disclosures, uint16(g))
					b.disclosures = append(b.disclosures, l.secret[:]...)
				} else {
					requests[g] = foliumRPCFrame(job, false)
				}
			}
		}
		b.RouteNS = time.Since(at).Nanoseconds()
		nextRoots := append([]common.Hash(nil), roots...)
		nextData := append([][]byte(nil), rootsData...)
		for g, list := range jobs {
			if len(list) == 0 {
				continue
			}
			m := &b.Lanes[g]
			m.Actions = len(list)
			m.Request = len(requests[g])
			at = time.Now()
			var job HistoricalJob
			if c.FoliumContract {
				var req foliumContractJob
				if e = decodeFoliumRPC(requests[g], &req, false); e != nil {
					return nil, e
				}
				if req.Terms != m.contract.terms || req.Terms.Height != height || req.Terms.Group != uint16(g) {
					return nil, fmt.Errorf("unfunded or stale job")
				}
				job = req.Job
			} else if e = decodeFoliumRPC(requests[g], &job, false); e != nil {
				return nil, e
			}
			var ans HistoricalAnswer
			if e = workers[g].Apply(job, &ans); e != nil {
				return nil, e
			}
			wire := foliumRPCFrame(ans, true)
			m.ServiceNS = time.Since(at).Nanoseconds()
			m.Reply = len(wire)
			at = time.Now()
			var decoded HistoricalAnswer
			if e = decodeFoliumRPC(wire, &decoded, true); e != nil {
				return nil, e
			}
			nextData[g], e = checkHistoricalAnswer(decoded, list, groups, keys[g].Public().(ed25519.PublicKey), height, g, roots[g])
			if e != nil {
				return nil, e
			}
			if in.rangePlan != nil {
				table := make(map[common.Hash][]byte)
				// Retain just the shared top-level branches that this signer proves.
				all := map[common.Hash][]byte{}
				for _, node := range decoded.Proof {
					all[common.BytesToHash(node.Key)] = node.Value
				}
				err := in.rangePlan.frontier(nextData[g], func(id common.Hash) ([]byte, error) { return all[id], nil }, func(k, v []byte) error { table[common.BytesToHash(k)] = v; return nil })
				if err != nil {
					return nil, err
				}
				frontierProofs[g] = table
			}
			if c.FoliumContract {
				m.contract.completeProof()
			}
			nextRoots[g] = decoded.Root
			for _, t := range list {
				remaining[int(t.Index)-first]--
			}
			m.VerifyNS = time.Since(at).Nanoseconds()
			for _, v := range decoded.Proof {
				m.Proof += len(v.Key) + len(v.Value)
			}
		}
		at = time.Now()
		for _, need := range remaining {
			if need != 0 {
				return nil, fmt.Errorf("missing settlement before block construction")
			}
		}
		if in.rangePlan != nil {
			b.State, e = in.rangePlan.merge(nextRoots, nextData, frontierProofs)
		} else {
			b.State, e = foliumPrefixRoot(nextRoots, nextData)
		}
		if e != nil {
			return nil, e
		}
		roots, rootsData = nextRoots, nextData
		b.MatchNS = time.Since(at).Nanoseconds()
		touched := map[int]bool{}
		for _, tx := range in.tx[first:stop] {
			applyLoadInput(ref, tx)
			touched[tx.from] = true
			touched[tx.to] = true
		}
		for i := range touched {
			if e := oracle.put(historicalKey(names[i]), foliumAccount{Nonce: ref[i].nonce, Balance: ref[i].balance}); e != nil {
				return nil, e
			}
		}
		if oracle.state.Hash() != b.State {
			return nil, fmt.Errorf("interval merge differs from independent full trie at height %d", height)
		}
		out.Blocks = append(out.Blocks, b)
	}
	// Compare all persistent follower accounts with an independent serial replay.
	for i, want := range ref {
		got, e := workers[groups[names[i]]].state.read(historicalKey(names[i]))
		if e != nil || got.Nonce != want.nonce || got.Balance.Cmp(want.balance) != 0 {
			return nil, fmt.Errorf("wrong native follower account %d", i)
		}
	}
	return out, nil
}
