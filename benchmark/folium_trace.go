// Native service measurements for the shared-clock Folium adapter.
// Logical state and the archive endpoint use the benchmark's common ledger.
package main

import (
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/gob"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/ethdb"
	"github.com/ethereum/go-ethereum/ethdb/memorydb"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/ethereum/go-ethereum/trie"
	"golang.org/x/crypto/sha3"
)

const foliumTraceVersion = "mpt-wire-v4"
const traceDir = "comparison/load/folium-service"

type foliumLaneSample struct {
	contract                       *foliumLock
	AccountWrites                  int `json:",omitempty"`
	Request, Reply, Proof, Actions int
	ServiceNS, VerifyNS            int64
}
type foliumBlock struct {
	disclosures, disclosureHeader        []byte
	ArchiveBytes                         int
	ArchivePackNS                        int64
	body                                 []byte
	packets                              [][]byte
	rootNodes                            [][]byte
	Lanes                                []foliumLaneSample
	RouteNS, MatchNS, SealNS, ValidateNS int64
	BodyBytes                            int
	State, Block                         common.Hash
}
type foliumTrace struct {
	Version, Input   string
	Batch, Followers int
	Coverage         string
	Blocks           []foliumBlock
}
type foliumAccount struct {
	AcAddress             string
	Nonce                 uint64
	Balance               *big.Int
	StorageRoot, CodeHash []byte
}
type foliumStore struct {
	disk  ethdb.Database
	nodes *trie.Database
	state *trie.Trie
	root  common.Hash
}

func (f *foliumStore) commit() error {
	root, set := f.state.Commit(false)
	if set != nil {
		if err := f.nodes.Update(trie.NewWithNodeSet(set)); err != nil {
			return err
		}
		if err := f.nodes.Commit(root, false); err != nil {
			return err
		}
	}
	t, err := trie.New(trie.TrieID(root), f.nodes)
	f.state = t
	f.root = root
	return err
}
func (f *foliumStore) read(key []byte) (foliumAccount, error) {
	var a foliumAccount
	b, err := f.state.Get(key)
	if err != nil {
		return a, err
	}
	err = gob.NewDecoder(bytes.NewReader(b)).Decode(&a)
	return a, err
}
func (f *foliumStore) put(key []byte, a foliumAccount) error {
	var b bytes.Buffer
	if err := gob.NewEncoder(&b).Encode(a); err != nil {
		return err
	}
	return f.state.Update(key, b.Bytes())
}
func foliumOwner(in *loadInput, key, n int) int {
	if in.rangePlan != nil {
		return in.rangePlan.byAccount[key]
	}
	if in.foliumPrefixes == nil {
		in.foliumPrefixes = make([]byte, len(in.addresses))
		for i, name := range in.addresses {
			in.foliumPrefixes[i] = historicalKeyBytes(name)[0]
		}
	}
	return fixedFoliumOwner(in.foliumPrefixes[key], n)
}
func foliumAddress(name string) []byte {
	raw, e := hex.DecodeString(strings.TrimPrefix(name, "0x"))
	if e != nil || len(raw) != 20 {
		return crypto.Keccak256([]byte(name))[12:]
	}
	return raw
}
func foliumSpec(c loadConfig) (int, string) {
	n := c.FoliumFollowers
	if n == 0 {
		n = 3
	}
	cover := c.FoliumProof
	if cover == "" {
		cover = "all"
	}
	return n, cover
}
func foliumInputID(in *loadInput) string {
	h := sha3.NewLegacyKeccak256()
	put := func(b []byte) { h.Write(binary.BigEndian.AppendUint64(nil, uint64(len(b)))); h.Write(b) }
	for i, a := range in.opening {
		put([]byte(in.addresses[i]))
		put(a.balance.Bytes())
		h.Write(binary.BigEndian.AppendUint64(nil, a.nonce))
		h.Write([]byte{byte(in.owners[i])})
	}
	for _, t := range in.tx {
		h.Write(binary.BigEndian.AppendUint64(nil, uint64(t.from)))
		h.Write(binary.BigEndian.AppendUint64(nil, uint64(t.to)))
		h.Write(binary.BigEndian.AppendUint64(nil, t.nonce))
		put(t.amount.Bytes())
	}
	return hex.EncodeToString(h.Sum(nil))
}
func foliumPath(input string, batch, n int, cover string) string {
	return filepath.Join(traceDir, fmt.Sprintf("%s-%s-%d-%d-%s.json.gz", foliumTraceVersion, input, batch, n, cover))
}

func lookupFolium(in *loadInput, c loadConfig, save bool) (*foliumTrace, error) {
	n, cover := foliumSpec(c)
	if n < 1 || n > committees || (cover != "sample" && cover != "all") {
		return nil, fmt.Errorf("invalid Folium measurement conditions")
	}
	id := foliumInputID(in)
	if c.Causal {
		if cover != "all" {
			return nil, fmt.Errorf("native worker requires full account coverage")
		}
		return samplePhysicalFolium(in, c, n, id)
	}
	p := foliumPath(id, c.Batch, n, cover)
	if f, err := os.Open(p); err == nil {
		defer f.Close()
		z, e := gzip.NewReader(f)
		if e != nil {
			return nil, e
		}
		defer z.Close()
		var t foliumTrace
		if e = json.NewDecoder(z).Decode(&t); e != nil {
			return nil, e
		}
		if t.Input != id || t.Batch != c.Batch || t.Followers != n || t.Version != foliumTraceVersion || t.Coverage != cover || len(t.Blocks) != (len(in.tx)+c.Batch-1)/c.Batch {
			return nil, fmt.Errorf("incorrect Folium trace %s", p)
		}
		return &t, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	t, err := sampleFolium(in, c.Batch, n, cover, id, false)
	if err != nil || !save {
		return t, err
	}
	if err = os.MkdirAll(traceDir, 0755); err != nil {
		return nil, err
	}
	f, err := os.CreateTemp(traceDir, ".sample-")
	if err != nil {
		return nil, err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	z := gzip.NewWriter(f)
	if err = json.NewEncoder(z).Encode(t); err != nil {
		return nil, err
	}
	if err = z.Close(); err != nil {
		return nil, err
	}
	if err = f.Close(); err != nil {
		return nil, err
	}
	return t, os.Rename(f.Name(), p)
}

type foliumTransaction struct {
	ID, Nonce uint64
	From, To  []byte
	Amount    *big.Int
}
type foliumEnvelope struct {
	Parent, State, TransactionsRoot common.Hash
	Transactions                    [][]byte
}
type foliumReceipt struct {
	Hash    common.Hash
	Success bool
}

func foliumTxRoot(bodies [][]byte) (common.Hash, error) {
	t := trie.NewEmpty(trie.NewDatabase(rawdb.NewMemoryDatabase()))
	for j, data := range bodies {
		key, e := rlp.EncodeToBytes(uint64(j))
		if e != nil {
			return common.Hash{}, e
		}
		if e = t.Update(key, data); e != nil {
			return common.Hash{}, e
		}
	}
	return t.Hash(), nil
}
func sampleFolium(in *loadInput, batch, n int, cover, id string, keepPackets bool) (*foliumTrace, error) {
	tmp, err := os.MkdirTemp("", "folium-ledger-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	parts := make([]foliumStore, n)
	keys := make([][]byte, len(in.opening))
	addr := make([][]byte, len(keys))
	owners := make([]int, len(keys))
	for g := range parts {
		f := &parts[g]
		f.disk, err = rawdb.NewLevelDBDatabase(filepath.Join(tmp, fmt.Sprint(g)), 16, 16, "folium/", false)
		if err != nil {
			return nil, err
		}
		defer f.disk.Close()
		f.nodes = trie.NewDatabase(f.disk)
		f.state = trie.NewEmpty(f.nodes)
	}
	for i, a := range in.opening {
		name := in.addresses[i]
		raw := foliumAddress(name)
		addr[i] = raw
		keys[i] = crypto.Keccak256(raw)
		owners[i] = foliumOwner(in, i, n)
		if err := parts[owners[i]].put(keys[i], foliumAccount{Nonce: a.nonce, Balance: a.balance}); err != nil {
			return nil, err
		}
	}
	for g := range parts {
		if err := parts[g].commit(); err != nil {
			return nil, err
		}
	}
	roots := make([]common.Hash, n)
	rootNodes := make([][]byte, n)
	for g, f := range parts {
		roots[g] = f.root
		rootNodes[g] = []byte{0x80}
		if roots[g] != crypto.Keccak256Hash(rootNodes[g]) {
			rootNodes[g], err = f.nodes.Node(f.root)
			if err != nil {
				return nil, err
			}
		}
	}
	out := &foliumTrace{Version: foliumTraceVersion, Input: id, Batch: batch, Followers: n, Coverage: cover}
	signers := makeSimKeys()
	var previous common.Hash
	for first := 0; first < len(in.tx); first += batch {
		stop := min(first+batch, len(in.tx))
		rows := in.tx[first:stop]
		b := foliumBlock{Lanes: make([]foliumLaneSample, n)}
		start := time.Now()
		jobs := make([][]int, n)
		bodies := make([][]byte, len(rows))
		ids := make([]common.Hash, len(rows))
		for j, t := range rows {
			data, e := rlp.EncodeToBytes(foliumTransaction{uint64(first + j), t.nonce, addr[t.from], addr[t.to], t.amount})
			if e != nil {
				return nil, e
			}
			bodies[j] = data
			ids[j] = crypto.Keccak256Hash(data)
			a, d := owners[t.from], owners[t.to]
			jobs[a] = append(jobs[a], j)
			if a != d {
				jobs[d] = append(jobs[d], j)
			}
		}
		requests := make([][]byte, n)
		for g, batchIDs := range jobs {
			msg := make([][]byte, len(batchIDs))
			for i, j := range batchIDs {
				msg[i] = bodies[j]
			}
			requests[g], err = rlp.EncodeToBytes(msg)
			if err != nil {
				return nil, err
			}
		}
		b.RouteNS = time.Since(start).Nanoseconds()
		expected := make([]int, len(rows))
		for g, batchIDs := range jobs {
			if len(batchIDs) == 0 {
				continue
			}
			f := &parts[g]
			metric := &b.Lanes[g]
			proof := memorydb.New()
			at := time.Now()
			var incoming [][]byte
			if err = rlp.DecodeBytes(requests[g], &incoming); err != nil {
				return nil, err
			}
			metric.Request = len(requests[g])
			parent := f.root
			touched := map[int]bool{}
			var subset []int
			results := make([]foliumReceipt, 0, len(batchIDs))
			for ix, body := range incoming {
				var tx foliumTransaction
				if err = rlp.DecodeBytes(body, &tx); err != nil {
					return nil, err
				}
				j := batchIDs[ix]
				if tx.ID != uint64(first+j) {
					return nil, fmt.Errorf("misrouted input")
				}
				pair := rows[j]
				if !bytes.Equal(tx.From, addr[pair.from]) || !bytes.Equal(tx.To, addr[pair.to]) {
					return nil, fmt.Errorf("invalid account on wire")
				}
				metric.Actions++
				for side, k := range [2]int{pair.from, pair.to} {
					if owners[k] != g {
						continue
					}
					a, e := f.read(keys[k])
					if e != nil {
						return nil, e
					}
					if side == 0 {
						if a.Balance.Cmp(tx.Amount) < 0 || a.Nonce != tx.Nonce {
							return nil, fmt.Errorf("invalid debit at %d", first+j)
						}
						a.Balance.Sub(a.Balance, tx.Amount)
						a.Nonce++
					} else {
						a.Balance.Add(a.Balance, tx.Amount)
					}
					if e = f.put(keys[k], a); e != nil {
						return nil, e
					}

					if !touched[k] && (cover == "all" || len(subset) == 0) {
						touched[k] = true
						subset = append(subset, k)
					}
				}
				results = append(results, foliumReceipt{crypto.Keccak256Hash(body), true})
			}
			if err = f.commit(); err != nil {
				return nil, err
			}
			for _, k := range subset {
				if err = f.state.Prove(keys[k], 0, proof); err != nil {
					return nil, err
				}
			}
			reply := foliumResultPacket{First: uint64(first), Group: uint64(g), Parent: parent, Root: f.root, Receipts: results}
			for _, k := range subset {
				v, e := f.state.Get(keys[k])
				if e != nil {
					return nil, e
				}
				reply.Leaves = append(reply.Leaves, historicalLeaf{keys[k], crypto.Keccak256(v)})
			}
			it := proof.NewIterator(nil, nil)
			for it.Next() {
				reply.Nodes = append(reply.Nodes, historicalLeaf{bytes.Clone(it.Key()), bytes.Clone(it.Value())})
				metric.Proof += len(it.Key()) + len(it.Value())
			}
			if e := it.Error(); e != nil {
				return nil, e
			}
			it.Release()
			data, e := rlp.EncodeToBytes(reply)
			if e != nil {
				return nil, e
			}
			packet := append(data, ed25519.Sign(signers[g], crypto.Keccak256(data))...)
			metric.ServiceNS = time.Since(at).Nanoseconds()
			at = time.Now()
			wantIDs := make([]common.Hash, len(batchIDs))
			wantKeys := map[string]bool{}
			for ix, j := range batchIDs {
				wantIDs[ix] = ids[j]
				for _, k := range [2]int{rows[j].from, rows[j].to} {
					if owners[k] == g && (cover == "all" || len(wantKeys) == 0) {
						wantKeys[string(keys[k])] = true
					}
				}
			}
			roots[g], rootNodes[g], err = verifyFoliumPacket(packet, signers[g].Public().(ed25519.PublicKey), first, g, roots[g], wantIDs, wantKeys)
			if err != nil {
				return nil, err
			}
			for _, j := range batchIDs {
				expected[j]++
			}
			metric.VerifyNS = time.Since(at).Nanoseconds()
			metric.Reply = len(packet)
			if keepPackets {
				b.packets = append(b.packets, packet)
			}

		}
		at := time.Now()
		b.State, err = foliumPrefixRoot(roots, rootNodes)
		if err != nil {
			return nil, err
		}
		if keepPackets {
			b.rootNodes = slices.Clone(rootNodes)
		}
		for j, t := range rows {
			want := 1
			if owners[t.from] != owners[t.to] {
				want = 2
			}
			if expected[j] != want {
				return nil, fmt.Errorf("missing matched receipt")
			}
		}
		b.MatchNS = time.Since(at).Nanoseconds()
		at = time.Now()
		txRoot, e := foliumTxRoot(bodies)
		if e != nil {
			return nil, e
		}
		payload, e := rlp.EncodeToBytes(foliumEnvelope{previous, b.State, txRoot, bodies})
		if e != nil {
			return nil, e
		}
		b.Block = crypto.Keccak256Hash(payload)
		b.BodyBytes = len(payload)
		if keepPackets {
			b.body = payload
		}
		b.SealNS = time.Since(at).Nanoseconds()
		at = time.Now()
		var envelope foliumEnvelope
		if e = rlp.DecodeBytes(payload, &envelope); e != nil {
			return nil, e
		}
		recomputed, e := foliumTxRoot(envelope.Transactions)
		if e != nil || envelope.Parent != previous || envelope.State != b.State || envelope.TransactionsRoot != recomputed || crypto.Keccak256Hash(payload) != b.Block {
			return nil, fmt.Errorf("received block does not match proposal")
		}
		b.ValidateNS = time.Since(at).Nanoseconds()
		previous = b.Block
		out.Blocks = append(out.Blocks, b)
	}
	ref := slices.Clone(in.opening)
	for _, t := range in.tx {
		applyLoadInput(ref, t)
	}
	for i, want := range ref {
		a, e := parts[owners[i]].read(keys[i])
		if e != nil || a.Nonce != want.nonce || a.Balance.Cmp(want.balance) != 0 {
			return nil, fmt.Errorf("native Folium final balance/nonce mismatch %d", i)
		}
	}
	return out, nil
}

type foliumCounters struct {
	Version, Input, Coverage                                           string
	ConsensusDomains                                                   int
	Followers, Blocks, BodyBytes, ProofBytes, ReturnedBytes, WorkItems int
	FollowerServiceNS, ProposerVerificationNS, ProposerSealNS          int64
}

func (t *foliumTrace) counters() *foliumCounters {
	c := &foliumCounters{ConsensusDomains: 1, Version: t.Version, Input: t.Input, Coverage: t.Coverage, Followers: t.Followers, Blocks: len(t.Blocks)}
	for _, b := range t.Blocks {
		c.BodyBytes += b.BodyBytes
		c.ProposerSealNS += b.SealNS
		c.ProposerVerificationNS += b.MatchNS
		for _, l := range b.Lanes {
			c.ProofBytes += l.Proof
			c.WorkItems += l.Actions
			c.ReturnedBytes += l.Reply
			c.FollowerServiceNS += l.ServiceNS
			c.ProposerVerificationNS += l.VerifyNS
		}
	}
	return c
}
func captureFolium(config, data string) error {
	var cases []loadConfig
	if err := readJSON(config, &cases, true); err != nil {
		return err
	}
	for i, c := range cases {
		in, err := readLoadInput(data, c)
		if err != nil {
			return err
		}
		if _, err = lookupFolium(in, c, true); err != nil {
			return fmt.Errorf("case %d: %w", i, err)
		}
		fmt.Printf("%d/%d\n", i+1, len(cases))
	}
	return nil
}

func validateNativeBlock(b *foliumBlock) error {
	var env foliumEnvelope
	if err := rlp.DecodeBytes(b.body, &env); err != nil {
		return err
	}
	root, err := foliumTxRoot(env.Transactions)
	if err != nil || root != env.TransactionsRoot || env.State != b.State || crypto.Keccak256Hash(b.body) != b.Block {
		return fmt.Errorf("invalid published Folium block")
	}
	return nil
}

// Preserve the single-window fixture's payer ranges and one credit owner.
func fixtureFolium(w window, cfg deployment, count int) (*foliumTrace, error) {
	in := &loadInput{}
	index := map[[2]int]int{}
	account := func(side, key int) int {
		k := [2]int{side, key}
		if id, ok := index[k]; ok {
			return id
		}
		id := len(in.addresses)
		index[k] = id
		in.addresses = append(in.addresses, fmt.Sprintf("fixture/%d/%d", side, key))
		g := receiverGroup
		v := w.initial.credits.values[key]
		if side == 0 {
			g = key / cfg.Span
			v = w.initial.debits.values[key]
		}
		in.owners = append(in.owners, g)
		in.opening = append(in.opening, loadAccount{new(big.Int).SetUint64(v), 0})
		return id
	}
	nonce := map[int]uint64{}
	for round := 0; round < count; round++ {
		for _, job := range w.tasks {
			for _, tx := range job {
				a, b := account(0, tx.payer), account(1, tx.recipient)
				in.tx = append(in.tx, loadTx{a, b, 55, big.NewInt(1), nonce[a]})
				nonce[a]++
			}
		}
	}
	return sampleFolium(in, len(in.tx)/count, 3, "all", foliumInputID(in), true)
}
