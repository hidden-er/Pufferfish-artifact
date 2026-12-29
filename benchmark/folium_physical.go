// Historical Folium execution service used by the pinned v1 overlay. Nodes
// receive transaction bytes at proposal time; no service-time table is read.
package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net"
	"net/rpc"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/ethdb/memorydb"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/ethereum/go-ethereum/trie"
)

type HistoricalConfig struct {
	Partitions       int
	Workers          []string
	Observer, Source string
	Case             loadConfig
}
type HistoricalTransfer struct {
	From, To     string
	Value        []byte
	Index, Nonce uint64
	Relayed      bool `rlp:",optional" json:",omitempty"`
}
type HistoricalJob struct {
	Parent common.Hash
	Height uint64
	Txs    []HistoricalTransfer
}
type historicalLeaf struct {
	Key   []byte
	Value []byte
}
type HistoricalAnswer struct {
	Height        uint64
	Group         uint64
	Parent, Root  common.Hash
	Hashes        []common.Hash
	Leaves, Proof []historicalLeaf
	Signature     []byte
}

func (a HistoricalAnswer) signed() []byte {
	a.Signature = nil
	b, e := rlp.EncodeToBytes(a)
	if e != nil {
		panic(e)
	}
	return crypto.Keccak256(b)
}
func historicalTxHash(t HistoricalTransfer) common.Hash {
	b, e := rlp.EncodeToBytes(t)
	if e != nil {
		panic(e)
	}
	return crypto.Keccak256Hash(b)
}
func historicalOutcome(tx HistoricalTransfer, actual *big.Int, ok bool) common.Hash {
	hash := historicalTxHash(tx)
	status := byte(0)
	if ok {
		status = 1
	}
	return crypto.Keccak256Hash([]byte{status}, hash[:], actual.Bytes())
}
func historicalKey(name string) []byte {
	b, e := hex.DecodeString(name)
	if e != nil {
		panic(e)
	}
	return crypto.Keccak256(b)
}

type HistoricalWorker struct {
	rangePlan      *foliumRangePlan
	directory      string
	causal         bool
	previousHeight uint64
	previousRoot   common.Hash
	mu             sync.Mutex
	state          foliumStore
	owners         map[string]int
	group          int
	keys           simKeys
	last           uint64
}

func (w *HistoricalWorker) Apply(req HistoricalJob, ans *HistoricalAnswer) (failure error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if req.Height <= w.last || len(req.Txs) == 0 {
		return fmt.Errorf("invalid follower height or empty batch")
	}
	if req.Parent != w.state.root {
		return fmt.Errorf("proposer requested a different parent")
	}
	defer func() {
		// Trie nodes are immutable. A refused job exposes no partial update to
		// its retry, including an error after the tentative root was persisted.
		if failure != nil {
			prior, e := trie.New(trie.TrieID(req.Parent), w.state.nodes)
			if e != nil {
				panic(e)
			}
			w.state.state = prior
			w.state.root = req.Parent
		}
	}()
	a := HistoricalAnswer{Height: req.Height, Group: uint64(w.group), Parent: w.state.root}
	leafKeys := map[string][]byte{}
	for _, tx := range req.Txs {
		value := new(big.Int).SetBytes(tx.Value)
		active := false
		var applied *big.Int
		for side, who := range []string{tx.From, tx.To} {
			g, ok := w.owners[who]
			if !ok {
				return fmt.Errorf("unknown account")
			}
			if g != w.group {
				continue
			}
			active = true
			key := historicalKey(who)
			x, e := w.state.read(key)
			if e != nil {
				return e
			}
			beforeBalance := new(big.Int).Set(x.Balance)
			if side == 0 {
				if x.Nonce != tx.Nonce {
					return fmt.Errorf("unexpected sender nonce for input %d", tx.Index)
				}
				if x.Balance.Cmp(value) < 0 {
					return fmt.Errorf("insufficient funds")
				}
				x.Balance.Sub(x.Balance, value)
				x.Nonce++
			} else {
				x.Balance.Add(x.Balance, value)
			}
			delta := new(big.Int).Sub(x.Balance, beforeBalance)
			if side == 0 {
				delta.Neg(delta)
			}
			if delta.Sign() < 0 || applied != nil && applied.Cmp(delta) != 0 {
				return fmt.Errorf("different settlement magnitudes")
			}
			applied = delta
			if e = w.state.put(key, x); e != nil {
				return e
			}
			leafKeys[who] = key
		}
		if !active {
			return fmt.Errorf("wrong owner")
		}
		a.Hashes = append(a.Hashes, historicalOutcome(tx, applied, true))
	}
	if e := w.state.commit(); e != nil {
		return e
	}
	a.Root = w.state.root
	proof := memorydb.New()
	names := make([]string, 0, len(leafKeys))
	for k := range leafKeys {
		names = append(names, k)
	}
	slices.Sort(names)
	for _, name := range names {
		key := leafKeys[name]
		if e := w.state.state.Prove(key, 0, proof); e != nil {
			return e
		}
		v, e := w.state.state.Get(key)
		if e != nil {
			return e
		}
		a.Leaves = append(a.Leaves, historicalLeaf{key, crypto.Keccak256(v)})
	}
	if w.rangePlan != nil {
		root, e := proof.Get(a.Root[:])
		if e != nil {
			return e
		}
		if e = w.rangePlan.frontier(root, w.state.nodes.Node, proof.Put); e != nil {
			return e
		}
	}
	it := proof.NewIterator(nil, nil)
	for it.Next() {
		a.Proof = append(a.Proof, historicalLeaf{bytes.Clone(it.Key()), bytes.Clone(it.Value())})
	}
	it.Release()
	a.Signature = ed25519.Sign(w.keys[w.group], a.signed())
	if e := w.saveTip(a.Root); e != nil {
		return e
	}
	w.previousHeight, w.previousRoot = w.last, req.Parent
	*ans = a
	w.last = req.Height
	return nil
}

func (w *HistoricalWorker) saveTip(root common.Hash) error {
	prefix := "latest"
	if w.causal {
		prefix = "candidate"
	}
	name := filepath.Join(w.directory, fmt.Sprintf("%s-%d", prefix, w.group))
	if e := os.WriteFile(name+".tmp", root[:], 0600); e != nil {
		return e
	}
	return os.Rename(name+".tmp", name)
}

type FoliumAbort struct {
	Height uint64
	Parent common.Hash
}

// Restoring a proposal only moves an immutable trie root. An older request must
// never undo a later job. A repeat abort for the same parent is harmless.
func (w *HistoricalWorker) Abort(x FoliumAbort, ack *bool) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.last < x.Height && w.state.root == x.Parent {
		*ack = true
		return nil
	}
	if w.last != x.Height || w.previousRoot != x.Parent {
		return fmt.Errorf("stale rollback")
	}
	t, e := trie.New(trie.TrieID(x.Parent), w.state.nodes)
	if e != nil {
		return e
	}
	if e = w.saveTip(x.Parent); e != nil {
		return e
	}
	w.state.state, w.state.root, w.last = t, x.Parent, w.previousHeight
	*ack = true
	return nil
}

type confirmedFoliumPartition struct {
	ExecuteStartNS, MatchedNS int64
	Height                    uint64
	Root                      common.Hash
	Followers                 []common.Hash
}
type historicalContext struct {
	mu        sync.Mutex
	pending   map[int]confirmedFoliumPartition
	cfg       HistoricalConfig
	in        *loadInput
	groups    map[string]int
	roots     []common.Hash
	rootNodes [][]byte
	keys      simKeys
}

func historicalOpen() (*historicalContext, error) {
	var c HistoricalConfig
	if e := readJSON("history.json", &c, true); e != nil {
		return nil, e
	}
	if c.Partitions > 0 && len(c.Workers)/c.Partitions > 16 || c.Partitions < 0 || c.Partitions > committees || len(c.Workers) < 1 || len(c.Workers) > len(makeSimKeys()) || len(c.Workers)%max(1, c.Partitions) != 0 || c.Case.Pattern != "history" {
		return nil, fmt.Errorf("invalid historical configuration")
	}
	in, e := readLoadInput(c.Source, c.Case)
	if e != nil {
		return nil, e
	}
	h := &historicalContext{pending: map[int]confirmedFoliumPartition{}, cfg: c, in: in, groups: map[string]int{}, roots: make([]common.Hash, len(c.Workers)), keys: makeSimKeys(), rootNodes: make([][]byte, len(c.Workers))}
	for i, k := range in.addresses {
		if c.Partitions == 0 {
			h.groups[k[2:]] = in.owners[i] * len(c.Workers) / committees
		} else {
			count := len(c.Workers) / c.Partitions
			local := foliumRange(int(historicalKey(k[2:])[0]>>4), count)
			addressSuffix, err := strconv.ParseUint(k[len(k)-8:], 16, 32)
			if err != nil {
				return nil, err
			}
			h.groups[k[2:]] = int(addressSuffix%uint64(c.Partitions))*count + local
		}
	}
	return h, nil
}
func historicalWorker(g int) error {
	h, e := historicalOpen()
	if e != nil {
		return e
	}
	dir := filepath.Join("state", fmt.Sprint(g))
	db, e := rawdb.NewLevelDBDatabase(dir, 16, 16, "folium/", false)
	if e != nil {
		return e
	}
	defer db.Close()
	w := &HistoricalWorker{group: g, owners: h.groups, keys: h.keys, causal: h.cfg.Case.Causal}
	w.state = foliumStore{disk: db, nodes: trie.NewDatabase(db)}
	w.state.state = trie.NewEmpty(w.state.nodes)
	for i, a := range h.in.opening {
		k := h.in.addresses[i][2:]
		if h.groups[k] == g {
			if e = w.state.put(historicalKey(k), foliumAccount{Nonce: a.nonce, Balance: a.balance}); e != nil {
				return e
			}
		}
	}
	if e = w.state.commit(); e != nil {
		return e
	}
	if e = os.WriteFile(fmt.Sprintf("initial-%d", g), w.state.root[:], 0600); e != nil {
		return e
	}
	if h.cfg.Partitions > 0 {
		blob := []byte{0x80}
		if w.state.root != crypto.Keccak256Hash(blob) {
			blob, e = w.state.nodes.Node(w.state.root)
			if e != nil {
				return e
			}
		}
		if e = os.WriteFile(fmt.Sprintf("initial-node-%d", g), blob, 0600); e != nil {
			return e
		}
	}
	svr := rpc.NewServer()
	if e = svr.RegisterName("Follower", w); e != nil {
		return e
	}
	l, e := net.Listen("tcp", h.cfg.Workers[g])
	if e != nil {
		return e
	}
	defer l.Close()
	svr.Accept(l)
	return nil
}

var historyOnce sync.Once
var historyState *historicalContext

func liveHistory() *historicalContext {
	historyOnce.Do(func() {
		h, e := historicalOpen()
		if e != nil {
			panic(e)
		}
		for g := range h.roots {
			b, e := os.ReadFile(fmt.Sprintf("initial-%d", g))
			if e != nil {
				panic(e)
			}
			h.roots[g] = common.BytesToHash(b)
			if h.cfg.Partitions > 0 {
				h.rootNodes[g], e = os.ReadFile(fmt.Sprintf("initial-node-%d", g))
				if e != nil {
					panic(e)
				}
			}
		}
		historyState = h
	})
	return historyState
}

// HistoricalPrime loads the input and genesis roots before the timed injector starts.
func HistoricalPrime() { liveHistory() }

// HistoricalExecute is called by v1 during block construction.
func HistoricalExecute(height uint64, txs []HistoricalTransfer) []byte {
	return HistoricalExecuteIn(0, height, txs)
}
func HistoricalExecuteIn(part int, height uint64, txs []HistoricalTransfer) []byte {
	started := time.Now().UnixNano()
	h := liveHistory()
	if h.cfg.Case.Causal {
		h.mu.Lock()
		defer h.mu.Unlock()
		if _, busy := h.pending[part]; busy {
			panic("new Folium proposal before prior block committed")
		}
	}
	width := len(h.roots) / max(1, h.cfg.Partitions)
	first := part * width
	owns := func(g int) bool { return g >= first && g < first+width }
	jobs := make([][]HistoricalTransfer, len(h.roots))
	want := make(map[uint64]int, len(txs))
	for _, t := range txs {
		if t.Index >= uint64(len(h.in.tx)) {
			panic("unknown input index")
		}
		x := h.in.tx[t.Index]
		if !h.cfg.Case.Causal {
			t.Nonce = x.nonce
		}
		if x.nonce != t.Nonce || h.in.addresses[x.from][2:] != t.From || h.in.addresses[x.to][2:] != t.To || x.amount.Cmp(new(big.Int).SetBytes(t.Value)) != 0 {
			panic("original workload mismatch")
		}
		a, b := h.groups[t.From], h.groups[t.To]
		if owns(a) == t.Relayed || (!owns(a) && !owns(b)) {
			panic("invalid relay stage for account owner")
		}
		if owns(a) {
			jobs[a] = append(jobs[a], t)
			want[t.Index]++
		}
		if a != b && owns(b) {
			jobs[b] = append(jobs[b], t)
			want[t.Index]++
		}
	}
	type answerFrom struct {
		group  int
		answer HistoricalAnswer
		err    error
	}
	replies := make(chan answerFrom, len(jobs))
	active := 0
	// All outgoing requests share one ordinary egress. Responses use the sending follower's link.
	var egress int64
	var rxMu sync.Mutex
	var rxFree time.Time
	for g, j := range jobs {
		if len(j) == 0 {
			continue
		}
		active++
		req := HistoricalJob{Parent: h.roots[g], Height: height, Txs: j}
		frame := foliumRPCFrame(req, false)
		egress += (int64(len(frame))*8_000_000_000 + h.cfg.Case.LinkBPS - 1) / h.cfg.Case.LinkBPS
		delay := time.Duration(egress + h.cfg.Case.PropagationNS)
		go func(g int, req HistoricalJob, delay time.Duration) {
			time.Sleep(delay)
			var a HistoricalAnswer
			if e := nativeRPC(h.cfg.Workers[g], "Follower.Apply", req, &a); e != nil {
				replies <- answerFrom{group: g, err: e}
				return
			}
			frame := foliumRPCFrame(a, true)
			wireTime := time.Duration((int64(len(frame))*8_000_000_000 + h.cfg.Case.LinkBPS - 1) / h.cfg.Case.LinkBPS)
			time.Sleep(time.Duration(h.cfg.Case.PropagationNS))
			if h.cfg.Case.Causal {
				rxMu.Lock()
				now := time.Now()
				if rxFree.Before(now) {
					rxFree = now
				}
				rxFree = rxFree.Add(wireTime)
				finish := rxFree
				rxMu.Unlock()
				time.Sleep(time.Until(finish))
			} else {
				time.Sleep(wireTime)
			}
			replies <- answerFrom{group: g, answer: a}
		}(g, req, delay)
	}
	nextRoots := slices.Clone(h.roots)
	nextNodes := slices.Clone(h.rootNodes)
	var refusal error
	seenGroup := make([]bool, len(jobs))
	for range active {
		r := <-replies
		a, g := r.answer, r.group
		if r.err != nil || g < 0 || g >= len(jobs) || a.Group != uint64(g) || len(jobs[g]) == 0 || seenGroup[g] {
			if refusal == nil {
				refusal = fmt.Errorf("missing or invalid result from worker %d: %v", g, r.err)
			}
			continue
		}
		seenGroup[g] = true
		blob, err := checkHistoricalAnswer(a, jobs[g], h.groups, h.keys[g].Public().(ed25519.PublicKey), height, g, h.roots[g])
		if err != nil {
			if refusal == nil {
				refusal = err
			}
			continue
		}
		for _, tx := range jobs[g] {
			want[tx.Index]--
		}
		nextNodes[g] = blob
		nextRoots[g] = a.Root
	}
	if refusal != nil {
		for g, j := range jobs {
			if len(j) == 0 {
				continue
			}
			var ok bool
			if e := nativeRPC(h.cfg.Workers[g], "Follower.Abort", FoliumAbort{height, h.roots[g]}, &ok); e != nil || !ok {
				panic("failed to restore rejected proposal")
			}
		}
		panic(refusal)
	}
	h.roots, h.rootNodes = nextRoots, nextNodes
	for _, n := range want {
		if n != 0 {
			panic("missing status")
		}
	}
	if h.cfg.Partitions > 0 {
		root, err := foliumPrefixRoot(h.roots[first:first+width], h.rootNodes[first:first+width])
		if err != nil {
			panic(err)
		}
		if h.cfg.Case.Causal && len(txs) > 0 {
			h.pending[part] = confirmedFoliumPartition{Height: height, Root: root, Followers: slices.Clone(h.roots[first : first+width]), ExecuteStartNS: started, MatchedNS: time.Now().UnixNano()}
		}
		return root.Bytes()
	}
	outer := trie.NewEmpty(trie.NewDatabase(rawdb.NewMemoryDatabase()))
	for g, r := range h.roots[first : first+width] {
		if e := outer.Update([]byte{byte(g)}, r[:]); e != nil {
			panic(e)
		}
	}
	return outer.Hash().Bytes()
}
func HistoricalCommit(height uint64, node int, txs []HistoricalTransfer, block, root, nativeID []byte) {
	HistoricalCommitIn(0, height, node, txs, block, root, nativeID)
}

var commitConfig HistoricalConfig
var commitConfigOnce sync.Once
var commitKeys simKeys

func HistoricalCommitIn(part int, height uint64, node int, txs []HistoricalTransfer, block, root, nativeID []byte) {
	if len(txs) == 0 {
		return
	}
	commitConfigOnce.Do(func() {
		commitKeys = makeSimKeys()
		if e := readJSON("history.json", &commitConfig, true); e != nil {
			panic(e)
		}
	})
	var timing confirmedFoliumPartition
	committedNS := time.Now().UnixNano()
	if commitConfig.Case.Causal && node == 0 {
		h := liveHistory()
		h.mu.Lock()
		pending, ok := h.pending[part]
		if !ok || pending.Height != height || !bytes.Equal(pending.Root[:], root) {
			panic("committed Folium root differs from proposal")
		}
		timing = pending
		data, e := json.Marshal(pending)
		if e != nil {
			panic(e)
		}
		name := fmt.Sprintf("confirmed-%d.json", part)
		if e = os.WriteFile(name+".tmp", data, 0600); e != nil {
			panic(e)
		}
		if e = os.Rename(name+".tmp", name); e != nil {
			panic(e)
		}
		delete(h.pending, part)
		h.mu.Unlock()
	}
	id := nativeContentID(block)
	a := NativeAck{Partition: part, Node: node, Window: int(height), Height: height, Kind: "commit", ContentID: id[:], NativeDigest: nativeID}
	if commitConfig.Partitions > 0 {
		a.RelayDomain = true
	}
	send := func() {
		a.Signature = ed25519.Sign(a.signingKey(&commitKeys), a.message())
		var ok bool
		notify := func(ack NativeAck) {
			if commitConfig.Case.Causal {
				time.Sleep(time.Duration(commitConfig.Case.PropagationNS))
			}
			if e := nativeRPC(commitConfig.Observer, "Observer.Observe", ack, &ok); e != nil {
				panic(e)
			}
		}
		if commitConfig.Case.Causal {
			go notify(a)
		} else {
			notify(a)
		}
	}
	send()
	if node < storeReplicas {
		dir := fmt.Sprintf("archive-%d", node)
		if commitConfig.Partitions > 0 {
			dir = fmt.Sprintf("archive-%d-%d", part, node)
		}
		if e := os.MkdirAll(dir, 0700); e != nil {
			panic(e)
		}
		var buf bytes.Buffer
		if e := json.NewEncoder(&buf).Encode(struct {
			Root, Block []byte
			Txs         []HistoricalTransfer
		}{root, block, txs}); e != nil {
			panic(e)
		}
		if e := nativeWrite(dir, height, NativeEntry{height, buf.Bytes(), a}); e != nil {
			panic(e)
		}
		durableNS := time.Now().UnixNano()
		a.Kind = "durable"
		send()
		if timing.Height != 0 {
			f, e := os.OpenFile(fmt.Sprintf("leader-phases-%d.csv", part), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
			if e != nil {
				panic(e)
			}
			_, e = fmt.Fprintf(f, "%d,%d,%d,%d,%d,%d\n", height, len(txs), timing.ExecuteStartNS, timing.MatchedNS, committedNS, durableNS)
			if closeErr := f.Close(); e == nil {
				e = closeErr
			}
			if e != nil {
				panic(e)
			}
		}
	}
}

func historicalRecover(g int) error {
	h, e := historicalOpen()
	if e != nil {
		return e
	}
	ref := slices.Clone(h.in.opening)
	for _, t := range h.in.tx {
		applyLoadInput(ref, t)
	}
	db, e := rawdb.NewLevelDBDatabase(filepath.Join("state", fmt.Sprint(g)), 16, 16, "folium/", true)
	if e != nil {
		return e
	}
	defer db.Close()
	var root []byte
	f := foliumStore{disk: db, nodes: trie.NewDatabase(db)}
	if h.cfg.Case.Causal {
		width := len(h.cfg.Workers) / h.cfg.Partitions
		var final confirmedFoliumPartition
		if e = readJSON(fmt.Sprintf("confirmed-%d.json", g/width), &final, true); e != nil {
			return e
		}
		if len(final.Followers) != width {
			return fmt.Errorf("incomplete confirmed root manifest")
		}
		root = final.Followers[g%width].Bytes()
	} else {
		root, e = os.ReadFile(fmt.Sprintf("latest-%d", g))
		if os.IsNotExist(e) {
			root, e = os.ReadFile(fmt.Sprintf("initial-%d", g))
		}
		if e != nil {
			return e
		}
	}
	f.state, e = trie.New(trie.TrieID(common.BytesToHash(root)), f.nodes)
	if e != nil {
		return e
	}
	for i, want := range ref {
		k := h.in.addresses[i][2:]
		if h.groups[k] != g {
			continue
		}
		v, e := f.read(historicalKey(k))
		if e != nil || v.Balance.Cmp(want.balance) != 0 || v.Nonce != want.nonce {
			return fmt.Errorf("cold state mismatch for %s", k)
		}
	}
	return nil
}
