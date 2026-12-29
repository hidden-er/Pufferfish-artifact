package main

import (
	"bytes"
	"crypto/ed25519"
	"math/big"
	"slices"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/ethereum/go-ethereum/trie"
)

// A sender still waiting for its uplink must not reserve the receiver ahead of
// a different sender whose packet actually arrives first.
func TestReceiverArrivalOrder(t *testing.T) {
	n := simNetwork{bps: 8_000_000_000, free: map[int]int64{}, rxFree: map[int]int64{}}
	var order []int
	n.send("busy", 1, 4, 0, 5000, func() {})
	n.send("late", 1, 3, 0, 12, func() { order = append(order, 1) })
	n.send("early", 2, 3, 0, 12, func() { order = append(order, 2) })
	n.drain()
	if !slices.Equal(order, []int{2, 1}) {
		t.Fatal(order)
	}
}

func TestSnapshotBundleCoversRequestedVersions(t *testing.T) {
	accounts := make([]loadAccount, 8)
	for i := range accounts {
		accounts[i] = loadAccount{big.NewInt(int64(i + 10)), uint64(i)}
	}
	v := newLoadLedger(accounts)
	keys, wire := snapshotBundle(v, map[int]bool{1: true, 2: true, 3: true, 7: true})
	got, _, err := readSnapshotBundle(keys, wire, v.leaves, v.nodes[1])
	if err != nil || len(got) != len(keys) || got[2].balance.Cmp(accounts[2].balance) != 0 {
		t.Fatal(err)
	}
	bad := bytes.Clone(wire)
	bad[len(bad)-1] ^= 1
	if _, _, err = readSnapshotBundle(keys, bad, v.leaves, v.nodes[1]); err == nil {
		t.Fatal("changed sibling accepted")
	}
	if _, _, err = readSnapshotBundle(keys[:2], wire, v.leaves, v.nodes[1]); err == nil {
		t.Fatal("unexpected remaining account data")
	}
}

func TestFoliumIndependentReplyRejectsWrongParentAndMissingReceipts(t *testing.T) {
	keys := makeSimKeys()
	p := foliumResultPacket{First: 100, Group: 1, Root: common.Hash{7}, Parent: common.Hash{3}}
	raw, err := rlp.EncodeToBytes(p)
	if err != nil {
		t.Fatal(err)
	}
	wire := append(raw, ed25519.Sign(keys[1], crypto.Keccak256(raw))...)
	public := keys[1].Public().(ed25519.PublicKey)
	if _, _, err = verifyFoliumPacket(wire, public, 100, 1, common.Hash{2}, nil, nil); err == nil {
		t.Fatal("wrong parent accepted")
	}
	if _, _, err = verifyFoliumPacket(wire, public, 100, 1, p.Parent, []common.Hash{{1}}, nil); err == nil {
		t.Fatal("missing receipt accepted")
	}
}

func TestRootEvidenceWaitsForEachVoter(t *testing.T) {
	var signals [orderReplicas]loadSignal
	count := 0
	signals[1].set()
	for i := range signals {
		signals[i].wait(func() { count++ })
	}
	if count != 1 {
		t.Fatal(count)
	}
	signals[2].set()
	if count != 2 {
		t.Fatal(count)
	}
}

func TestRootFrontierStopsAtCertifiedNode(t *testing.T) {
	acc := make([]loadAccount, 8)
	for i := range acc {
		acc[i] = loadAccount{big.NewInt(int64(i + 5)), uint64(i)}
	}
	base := newLoadLedger(acc)
	f := newRootFrontier(8, map[int]bool{0: true, 1: true, 2: true, 3: true, 7: true}, map[int]bool{2: true})
	if !slices.Equal(f.stops, []int{2, 6, 14, 15}) {
		t.Fatal(f.stops)
	}
	wire := f.encode(base)
	nodes, e := f.verify(wire, base.nodes[1])
	if e != nil || nodes[2] != base.nodes[2] {
		t.Fatal(e)
	}
	if _, ok := nodes[8]; ok {
		t.Fatal("opened a leaf inside a certified subtree")
	}
	wire[3] ^= 1
	if _, e = f.verify(wire, base.nodes[1]); e == nil {
		t.Fatal("accepted a different old root")
	}
}

func TestFoliumTwoLegSettlementAndRollback(t *testing.T) {
	keys := makeSimKeys()
	sender, recipient := "0000000000000000000000000000000000000001", "0000000000000000000000000000000000000002"
	owners := map[string]int{sender: 0, recipient: 1}
	names := []string{sender, recipient}
	var workers [2]HistoricalWorker
	var parents [2]common.Hash
	for g := range workers {
		db := rawdb.NewMemoryDatabase()
		t.Cleanup(func() { _ = db.Close() })
		w := &workers[g]
		w.keys, w.owners, w.group, w.directory, w.causal = keys, owners, g, t.TempDir(), true
		w.state = foliumStore{disk: db, nodes: trie.NewDatabase(db)}
		w.state.state = trie.NewEmpty(w.state.nodes)
		if e := w.state.put(historicalKey(names[g]), foliumAccount{Balance: big.NewInt(20)}); e != nil {
			t.Fatal(e)
		}
		if e := w.state.commit(); e != nil {
			t.Fatal(e)
		}
		parents[g] = w.state.root
	}
	tx := HistoricalTransfer{From: sender, To: recipient, Value: []byte{3}}
	stale := tx
	stale.Nonce = 1
	var rejected HistoricalAnswer
	if e := workers[0].Apply(HistoricalJob{parents[0], 1, []HistoricalTransfer{stale}}, &rejected); e == nil {
		t.Fatal("accepted a transmitted nonce ahead of the payer")
	}
	jobs := []HistoricalTransfer{tx}
	for g := range workers {
		w := &workers[g]
		var a HistoricalAnswer
		if e := w.Apply(HistoricalJob{parents[g], 1, jobs}, &a); e != nil {
			t.Fatal(e)
		}
		if _, e := checkHistoricalAnswer(a, jobs, owners, keys[g].Public().(ed25519.PublicKey), 1, g, parents[g]); e != nil {
			t.Fatal(e)
		}
		if g == 1 {
			a.Hashes[0] = historicalOutcome(tx, big.NewInt(2), true)
			a.Signature = ed25519.Sign(keys[g], a.signed())
			if _, e := checkHistoricalAnswer(a, jobs, owners, keys[g].Public().(ed25519.PublicKey), 1, g, parents[g]); e == nil {
				t.Fatal("accepted mismatched signed settlement magnitudes")
			}
		}
	}
	for g := range workers {
		w := &workers[g]
		var ok bool
		if e := w.Abort(FoliumAbort{1, parents[g]}, &ok); e != nil || !ok {
			t.Fatal(e)
		}
		if e := w.Abort(FoliumAbort{1, parents[g]}, &ok); e != nil {
			t.Fatal(e)
		}
		old, e := w.state.read(historicalKey(names[g]))
		if e != nil || old.Balance.Cmp(big.NewInt(20)) != 0 || old.Nonce != 0 {
			t.Fatal("unmatched debit or credit was visible")
		}
		var replay HistoricalAnswer
		if e = w.Apply(HistoricalJob{parents[g], 2, jobs}, &replay); e != nil {
			t.Fatal(e)
		}
		if e = w.Abort(FoliumAbort{1, parents[g]}, &ok); e == nil {
			t.Fatal("an old abort undid a later proposal")
		}
	}
}

func TestFoliumFundedClaimBindsQuorumHeaderAndPair(t *testing.T) {
	keys := makeSimKeys()
	id := common.BytesToHash([]byte{41})
	scope := make([]byte, 105)
	copy(scope[8:40], id[:])
	scope[40] = 'T'
	tag := keccak256(scope)
	var votes []foliumRewardVote
	for i := range orderQuorum {
		votes = append(votes, foliumRewardVote{i, ed25519.Sign(keys[orderPID+i], tag[:])})
	}
	if e := checkRewardCertificate(scope, votes, &keys, id); e != nil {
		t.Fatal(e)
	}
	if e := checkRewardCertificate(scope, votes[:orderQuorum-1], &keys, id); e == nil {
		t.Fatal("reward accepted without quorum")
	}
	dupes := slices.Clone(votes)
	dupes[1] = dupes[0]
	if e := checkRewardCertificate(scope, dupes, &keys, id); e == nil {
		t.Fatal("counted a signer twice")
	}
	lock := openFoliumLock(7, 2)
	reveal := append([]byte{0, 2}, lock.secret[:]...)
	if e := lock.claim(7, id, id, reveal); e == nil {
		t.Fatal("reward was available before proof acceptance")
	}
	lock.completeProof()
	if err := lock.claim(7, id, common.Hash{}, reveal); err == nil {
		t.Fatal("claim ignored confirmed block identity")
	}
	wrong := slices.Clone(reveal)
	wrong[1] = 3
	if e := lock.claim(7, id, id, wrong); e == nil {
		t.Fatal("another follower redeemed this lock")
	}
	if e := lock.claim(7, id, id, reveal); e != nil {
		t.Fatal(e)
	}
	if e := lock.claim(7, id, id, reveal); e == nil {
		t.Fatal("same claim paid twice")
	}
}
