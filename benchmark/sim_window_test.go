package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"os"
	"testing"
)

func TestVirtualSenderFIFO(t *testing.T) {
	n := simNetwork{bps: 8_000_000_000, propagation: 1000, free: map[int]int64{}}
	var arrived []int64
	for _, src := range []int{1, 1, 2} {
		n.send("m", src, 7, 0, 20, func() { arrived = append(arrived, n.now) })
	}
	n.drain()
	a, b, c := n.messages[0], n.messages[1], n.messages[2]
	if a.SendNS != 0 || b.SendNS != int64(a.Bytes) || c.SendNS != 0 || arrived[0] != arrived[1] || arrived[2] != b.ArrivalNS {
		t.Fatal(n.messages, arrived)
	}
}
func TestQuorumRequiresDistinctMatchingMembers(t *testing.T) {
	key := makeSimKeys()
	w := simWindow(1, committees, 1)
	body := make([]byte, writeBytes)
	h := packetDigest(w.scope, batchUpdate, 0, body)
	makeVote := func(id int, d digest) vote { return vote{id, d, ed25519.Sign(key[id], d[:])} }
	c := voteCollector{body: body, hash: h, votes: []vote{makeVote(0, h), makeVote(0, h), makeVote(1, digest{}), makeVote(members, h)}}
	if _, ok := formCertificate(0, &c); ok {
		t.Fatal("accepted votes without quorum")
	}
	for m := 2; m <= quorum; m++ {
		c.votes = append(c.votes, makeVote(m, h))
	}
	cert, ok := formCertificate(0, &c)
	if !ok || cert.verify(&w, 0, batchUpdate, &key) != nil {
		t.Fatal("failed to verify quorum")
	}
	cert.packet[len(cert.packet)-1] ^= 1
	if cert.verify(&w, 0, batchUpdate, &key) == nil {
		t.Fatal("accepted altered output")
	}
}

func TestDistributedRepeatedVersionsAndPublication(t *testing.T) {
	w := simWindow(2, committees, 5)
	// Two successive writes to the same recipient inside a task, followed by
	// another task. Exhaust the payer so successors also check failed-write versions.
	w.tasks[0][1] = w.tasks[0][0]
	w.tasks[1][0] = w.tasks[0][0]
	debits := append([]uint64(nil), w.initial.debits.values...)
	debits[w.tasks[0][0].payer] = 1
	w.initial.debits = treeFromValues(debits)
	cfg := deployment{Span: 2, LinkBPS: 1_000_000_000, PropagationNS: 1_000_000}
	keys := makeSimKeys()
	cal := hashCalibration{Algorithm: hashAlgorithm, LeafNS: 43, ParentNS: 47, PacketNSByMaterial: map[int]float64{}}
	scratch, replica := newWorkspace(2*fixtureWidth), newWorkspace(2*fixtureWidth)
	cost := placementCosts{LeafNS: 56, ParentNS: 61, DigestNSPerByte: .4, WorkerOtherNSPerByte: 3, StoreOtherNSPerByte: .1}
	for _, mode := range simModes {
		s := distributedWindow{w: w, mode: mode, keys: &keys, cal: &cal, scratch: &scratch, replicaScratch: &replica}
		for range storeReplicas {
			f, err := os.CreateTemp(t.TempDir(), "wal-")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { f.Close() })
			s.replicaFiles = append(s.replicaFiles, f)
		}
		if err := s.run(cfg, &cost); err != nil {
			t.Fatal(err)
		}
		if s.graph.inputs[1][0].recipient != (writeRef{0, 1}) || s.graph.inputs[0][1].payer != (writeRef{0, 0}) {
			t.Fatal("wrong writer")
		}
		for _, stage := range []int64{s.sample.ConfirmedNS, s.sample.DurableNS} {
			if stage <= s.sample.MaterializedNS {
				t.Fatal("premature publication")
			}
		}
		if s.sample.PublishedNS != max(s.sample.ConfirmedNS, s.sample.DurableNS) {
			t.Fatal("incorrect publication gate")
		}
		for _, file := range s.replicaFiles {
			data, err := os.ReadFile(file.Name())
			if err != nil {
				t.Fatal(err)
			}
			if len(data) < 9 || int(binary.BigEndian.Uint32(data))+4 != len(data) || data[4] != byte(mode) {
				t.Fatal("incomplete WAL frame")
			}
			meta := scopeMaterial(&w, &s.plan)
			offset := 9 + len(meta)
			if int(binary.BigEndian.Uint32(data[5:])) != len(meta) || !bytes.Equal(data[9:offset], meta) || !bytes.Equal(data[offset:offset+32], s.publication.slot.id[:]) || !bytes.Equal(data[offset+96:], s.publication.slot.bundle) {
				t.Fatal("wrong recovery entry")
			}
		}
		slot := &s.publication.slot
		slot.roots[0][0] ^= 1
		s.checkReplica(orderPID, func() { t.Fatal("accepted wrong root") })
		if s.err == nil {
			t.Fatal("bad checkpoint root accepted")
		}
	}
}
