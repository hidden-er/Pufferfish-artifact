//go:build ignore

// Standalone serial replay of the formal trace. No simulator state is reused.
package main

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"math/bits"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/ethereum/go-ethereum/crypto"
	"golang.org/x/crypto/sha3"
)

type Config struct {
	Batch, Total, Offset, AccountPairs, WorkerHosts, CrossPercent int
	Pattern                                                       string
	LedgerHashOrder                                               bool
}
type Tx struct {
	from, to string
	v        *big.Int
	nonce    uint64
}
type A struct {
	bal   *big.Int
	nonce uint64
	index int
	hash  []byte
	owner int
}
type Oracle struct {
	InputHash       string
	Roots           []string
	PorygonRoots    []string `json:",omitempty"`
	Accounts, Cross int
	Logical         string
}

func check(e error) {
	if e != nil {
		panic(e)
	}
}

var addresses = map[[3]int]string{}

func addr(side, i, x int, hot bool) string {
	target := bits.Reverse8(byte(i)) & 248
	if hot {
		target &= 128
	}
	if side == 1 && 25*((i/2+i/32)%4) < x {
		target ^= 128
	}
	k := [3]int{side, i, int(target)}
	if x, ok := addresses[k]; ok {
		return x
	}
	var b [20]byte
	b[0] = byte(side + 1)
	binary.BigEndian.PutUint64(b[4:12], uint64(i))
	for j := uint64(0); ; j++ {
		binary.BigEndian.PutUint64(b[12:], j)
		if crypto.Keccak256(b[:])[0]&248 == target {
			x := "0x" + hex.EncodeToString(b[:])
			addresses[k] = x
			return x
		}
	}
}

// Cache independent serial subtrees. Mark only paths touched since the
// preceding publication. Missing leaves use the protocol's all-zero digest.
type serialTree struct {
	keys   []string
	states map[string]*A
	nodes  [][32]byte
	dirty  []bool
}

func newTree(keys []string, states map[string]*A) *serialTree {
	leaves := 1 << bits.Len(uint(len(keys)-1))
	t := &serialTree{keys, states, make([][32]byte, 2*leaves), make([]bool, 2*leaves)}
	for i := range t.dirty {
		t.dirty[i] = true
	}
	return t
}

func (t *serialTree) touch(index int) {
	for n := len(t.nodes)/2 + index; n > 0 && !t.dirty[n]; n /= 2 {
		t.dirty[n] = true
	}
}

func (t *serialTree) hash(n int) [32]byte {
	if t.dirty[n] {
		t.dirty[n] = false
		i := n - len(t.nodes)/2
		if i < 0 {
			left, right := t.hash(2*n), t.hash(2*n+1)
			t.nodes[n] = crypto.Keccak256Hash([]byte{1}, left[:], right[:])
		} else if i < len(t.keys) {
			a := t.states[t.keys[i]]
			b := binary.BigEndian.AppendUint32([]byte{0}, uint32(i))
			b = binary.BigEndian.AppendUint64(b, a.nonce)
			t.nodes[n] = crypto.Keccak256Hash(b, a.bal.Bytes())
		}
	}
	return t.nodes[n]
}

func (t *serialTree) root() string {
	h := t.hash(1)
	return hex.EncodeToString(h[:])
}

func serial(rows [][]string, c Config, rootByTx []int) Oracle {
	txs := make([]Tx, c.Total)
	states := map[string]*A{}
	var keys []string
	for i, r := range rows[c.Offset : c.Offset+c.Total] {
		from, to := strings.ToLower(r[3]), strings.ToLower(r[4])
		if c.Pattern != "history" {
			k := i % c.AccountPairs
			from = addr(0, k, c.CrossPercent, c.Pattern == "two-prefix")
			to = addr(1, k, c.CrossPercent, c.Pattern == "two-prefix")
		}
		for _, k := range []string{from, to} {
			if states[k] == nil {
				raw, e := hex.DecodeString(k[2:])
				check(e)
				dig := crypto.Keccak256(raw)
				states[k] = &A{bal: big.NewInt(1), hash: dig, owner: int(dig[0]) * c.WorkerHosts / 256}
				keys = append(keys, k)
			}
		}
		v, ok := new(big.Int).SetString(r[8], 10)
		if !ok || v.Sign() < 0 {
			panic("amount")
		}
		states[from].bal.Add(states[from].bal, v)
		txs[i] = Tx{from: from, to: to, v: v}
	}
	sort.Strings(keys)
	standard := append([]string(nil), keys...)
	if c.LedgerHashOrder {
		sort.SliceStable(keys, func(i, j int) bool { return bytes.Compare(states[keys[i]].hash, states[keys[j]].hash) < 0 })
	}
	h := sha3.NewLegacyKeccak256()
	u := func(x uint64) { binary.Write(h, binary.BigEndian, x) }
	put := func(b []byte) { u(uint64(len(b))); h.Write(b) }
	for i, k := range keys {
		a := states[k]
		a.index = i
		put([]byte(k))
		put(a.bal.Bytes())
		u(0)
		h.Write([]byte{byte(a.owner)})
	}
	out := Oracle{Accounts: len(keys)}
	// The workload hash and sender nonces are fixed in original input order,
	// independently of the publication schedule under verification.
	next := make([]uint64, len(keys))
	batches := make([][]int, 0)
	for i := range txs {
		t := &txs[i]
		a, b := states[t.from], states[t.to]
		t.nonce = next[a.index]
		next[a.index]++
		u(uint64(a.index))
		u(uint64(b.index))
		u(t.nonce)
		put(t.v.Bytes())
		if a.owner != b.owner {
			out.Cross++
		}
		batch := i / c.Batch
		if rootByTx != nil {
			batch = rootByTx[i]
		}
		if batch < 0 || batch >= len(txs) {
			panic("invalid publication index")
		}
		for len(batches) <= batch {
			batches = append(batches, nil)
		}
		batches[batch] = append(batches[batch], i)
	}
	out.InputHash = hex.EncodeToString(h.Sum(nil))
	tree := newTree(keys, states)
	for batch, ids := range batches {
		if len(ids) == 0 {
			panic("empty publication")
		}
		// All debits were funded up front. Within one publication, process
		// transfers in input order and check the nonce of every debit.
		for _, i := range ids {
			t := txs[i]
			a, b := states[t.from], states[t.to]
			if a.nonce != t.nonce || a.bal.Cmp(t.v) < 0 {
				panic(fmt.Sprintf("invalid debit at publication %d, input %d", batch, i))
			}
			a.bal.Sub(a.bal, t.v)
			b.bal.Add(b.bal, t.v)
			a.nonce++
			tree.touch(a.index)
			tree.touch(b.index)
		}
		out.Roots = append(out.Roots, tree.root())
	}
	out.Logical = out.Roots[len(out.Roots)-1]
	if c.LedgerHashOrder {
		out.Logical = newTree(standard, states).root()
	}
	return out
}

// Porygon can publish local and cross-shard effects in separate batches.
// Read only the membership of each publication, never its state or root.
func publicationOrder(cells, label string, total int) []int {
	f, err := os.Open(filepath.Join(cells, label, "cells.jsonl.gz"))
	check(err)
	defer f.Close()
	stream, err := gzip.NewReader(f)
	check(err)
	defer stream.Close()
	decoder := json.NewDecoder(stream)
	for {
		var row struct {
			Protocol string
			Mixed    struct{ RootByTx []int }
		}
		if err := decoder.Decode(&row); err == io.EOF {
			panic("missing Porygon observation: " + label)
		} else {
			check(err)
		}
		if row.Protocol == "Porygon" {
			if len(row.Mixed.RootByTx) != total {
				panic("incomplete publication order: " + label)
			}
			return row.Mixed.RootByTx
		}
	}
}

func main() {
	var p struct {
		Jobs []struct {
			Label, Protocol string
			Config          Config
		}
	}
	data, e := os.ReadFile(os.Args[1])
	check(e)
	check(json.Unmarshal(data, &p))
	f, e := os.Open(os.Args[2])
	check(e)
	rows, e := csv.NewReader(f).ReadAll()
	check(e)
	if len(rows) != 300000 {
		panic("length")
	}
	memo := map[Config]Oracle{}
	type replayKey struct {
		Config Config
		Order  [32]byte
	}
	bySchedule := map[replayKey][]string{}
	all := map[string]Oracle{}
	for _, j := range p.Jobs {
		if _, ok := memo[j.Config]; !ok {
			memo[j.Config] = serial(rows, j.Config, nil)
		}
		o := memo[j.Config]
		if len(os.Args) > 3 && (j.Protocol == "" || j.Protocol == "Porygon") {
			order := publicationOrder(os.Args[3], j.Label, j.Config.Total)
			encoded, err := json.Marshal(order)
			check(err)
			key := replayKey{j.Config, crypto.Keccak256Hash(encoded)}
			if _, ok := bySchedule[key]; !ok {
				replay := serial(rows, j.Config, order)
				if replay.InputHash != o.InputHash || replay.Roots[len(replay.Roots)-1] != o.Roots[len(o.Roots)-1] {
					panic("serial publication mismatch: " + j.Label)
				}
				bySchedule[key] = replay.Roots
			}
			o.PorygonRoots = bySchedule[key]
		}
		all[j.Label] = o
	}
	fmt.Fprintln(os.Stderr, "serial input classes", len(memo), "Porygon schedules", len(bySchedule))
	check(json.NewEncoder(os.Stdout).Encode(all))
}
