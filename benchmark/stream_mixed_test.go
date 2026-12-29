package main

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// The public history used in the mixed sweep contains no self-transfers.
// Exercise self transfer, a shared local/cross key and a delayed future nonce
// through all three normal protocol entry points with real terminal receipts.
func TestMixedSelfTransferAndPairedFinality(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mixed.csv")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	pairs := [][2]int{{0, 0}, {0, 1}, {0, committees}, {2, 2 + committees}, {2, 1}, {committees, 3}, {3, 3}, {3, 2}}
	for _, pair := range pairs {
		fmt.Fprintf(f, "0,0,0,0x%040x,0x%040x,0,0,0,17\n", pair[0], pair[1])
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	var model loadModel
	if err := readJSON("comparison/load/service.json", &model, false); err != nil {
		t.Fatal(err)
	}
	prices, err := loadStreamPrices("")
	if err != nil {
		t.Fatal(err)
	}
	ratio := 50
	c := loadConfig{Batch: 4, Total: 8, Rate: 16000, Inflight: 4, Cost: "p50", Retry: "retry", CPUFactor: 1, LinkBPS: 1e9, StorageBPS: 25e9, PropagationNS: 2e7, Pattern: "history", HistorySpan: 8, CrossPercent: &ratio, OCState: true, Record: true, SenderNonce: true}
	in, err := readLoadInput(path, c)
	if err != nil {
		t.Fatal(err)
	}
	for _, ss := range []bool{false, true} {
		c.SameSlotRelease = ss
		for _, p := range []string{"ours", "Porygon", "Folium"} {
			r, err := measureLoad(in, c, p, model, &prices)
			if err != nil {
				t.Fatalf("%s: %v", p, err)
			}
			if r.Mixed.SelfTransfers != 2 || r.Mixed.Local != 4 || r.Mixed.Cross != 4 || r.Mixed.AccountsChecked != len(in.addresses) {
				t.Fatalf("%s: incorrect mixed ledger coverage", p)
			}
		}
	}
	// A proposal-timed follower starts on its reserved slot. Every replica
	// receives the transaction bodies, including when both sides share an owner.
	c.FoliumAtProposal = true
	c.ResourceDetail = true
	c.FoliumCommitArchive = true
	c.ReplicaConfirmations = true
	c.SlotPeriodNS = 250_000_000
	r, err := measureLoad(in, c, "Folium", model, &prices)
	if err != nil {
		t.Fatal(err)
	}
	expected := len(in.tx)
	for _, tx := range in.tx {
		if foliumOwner(in, tx.from, 3) != foliumOwner(in, tx.to, 3) {
			expected++
		}
	}
	for _, mark := range r.EndpointMarks {
		if mark[3] < mark[2] {
			t.Fatal("archive receipt predates commit")
		}
	}
	if r.Folium.ConsensusDomains != 1 || r.Folium.Followers != 3 || r.Folium.Blocks != 2 || r.Folium.WorkItems != expected || r.Folium.ProofBytes == 0 || r.Slots != 2 {
		t.Fatalf("incorrect Folium work or coverage: %+v", r.Folium)
	}
	if r.Resources.WireByKind["CommitNotification"][0] != 2*orderReplicas {
		t.Fatal("missing independent commit notifications")
	}
	pp := r.Resources.WireByKind["PrePrepare"]
	if pp[0] != 2*(orderReplicas-1) || pp[1] < int64(orderReplicas-1)*int64(r.Folium.BodyBytes) {
		t.Fatalf("incomplete proposal broadcast: %v", pp)
	}
	for i, tick := range r.FirstDispatchNS {
		if tick != int64(1+i/c.Batch)*c.SlotPeriodNS || r.PublishedNS[i] <= tick {
			t.Fatalf("transaction %d dispatched at %d, published at %d", i, tick, r.PublishedNS[i])
		}
	}

}
