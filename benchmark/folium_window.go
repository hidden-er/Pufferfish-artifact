package main

import (
	"bytes"
	"crypto/ed25519"
	"fmt"
	"slices"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/rlp"
)

type foliumArchive struct {
	Block     []byte
	Packets   [][]byte
	RootNodes [][]byte
}

func (a *foliumArchive) verify(b *foliumBlock, keys *simKeys) error {
	if !bytes.Equal(a.Block, b.body) || len(a.RootNodes) != len(b.Lanes) || len(a.Packets) != len(b.packets) {
		return fmt.Errorf("incomplete Folium archive")
	}
	if err := validateNativeBlock(b); err != nil {
		return err
	}
	roots := make([]common.Hash, len(a.RootNodes))
	for g, blob := range a.RootNodes {
		roots[g] = crypto.Keccak256Hash(blob)
	}
	seen := make(map[int]bool)
	for _, p := range a.Packets {
		var header foliumResultPacket
		end := len(p) - ed25519.SignatureSize
		if end <= 0 || rlp.DecodeBytes(p[:end], &header) != nil || header.Group >= uint64(len(roots)) {
			return fmt.Errorf("invalid archived follower record")
		}
		g := int(header.Group)
		packet, err := decodeFoliumPacket(p, keys[g].Public().(ed25519.PublicKey))
		if err != nil || seen[g] || b.Lanes[g].Actions == 0 || roots[g] != packet.Root {
			return fmt.Errorf("invalid archived owner root")
		}
		seen[g] = true
	}
	root, err := foliumPrefixRoot(roots, a.RootNodes)
	if err != nil || root != b.State {
		return fmt.Errorf("invalid archived prefix root")
	}

	return nil
}

// Translate the native archive to the common balance oracle after publication.
func replayFoliumFixture(w *window, archive []byte) (snapshot, error) {
	var a foliumArchive
	var env foliumEnvelope
	if err := rlp.DecodeBytes(archive, &a); err != nil {
		return snapshot{}, err
	}
	if err := rlp.DecodeBytes(a.Block, &env); err != nil {
		return snapshot{}, err
	}
	balances := [2][]uint64{slices.Clone(w.initial.debits.values), slices.Clone(w.initial.credits.values)}
	accounts := [2]map[string]int{{}, {}}
	for side, vs := range balances {
		for i := range vs {
			addr := crypto.Keccak256([]byte(fmt.Sprintf("fixture/%d/%d", side, i)))[12:]
			accounts[side][string(addr)] = i
		}
	}
	for _, body := range env.Transactions {
		var t foliumTransaction
		if err := rlp.DecodeBytes(body, &t); err != nil {
			return snapshot{}, err
		}
		x, ok1 := accounts[0][string(t.From)]
		y, ok2 := accounts[1][string(t.To)]
		if !ok1 || !ok2 || !t.Amount.IsUint64() || balances[0][x] < t.Amount.Uint64() {
			return snapshot{}, fmt.Errorf("invalid transfer in Folium archive")
		}
		balances[0][x] -= t.Amount.Uint64()
		balances[1][y] += t.Amount.Uint64()
	}
	return snapshot{treeFromValues(balances[0]), treeFromValues(balances[1])}, nil
}

func runFoliumFixture(s *distributedWindow, cfg deployment, recovered *snapshot) (systemRow, error) {
	b := s.nativeBlock
	r := systemRow{Protocol: "Folium", Transactions: committees * cfg.Span}
	s.net = networkFor(cfg)
	s.net.work(orderPID, "route_or_split", time.Duration(b.RouteNS), 0, func() {})
	s.net.drain()
	r.phase("route_or_split", &s.net, s.net.now)

	s.net = networkFor(cfg)
	merged := threshold(len(b.packets), func() {
		s.net.work(orderPID, "match_and_merge", time.Duration(b.MatchNS), 0, func() { s.sample.MaterializedNS = s.net.now })
	})
	for g, lane := range b.Lanes {
		if lane.Actions == 0 {
			continue
		}
		pid := ownerPID(g)
		s.net.send("Subtransactions", orderPID, pid, g, lane.Request, func() {
			s.net.work(pid, "mpt_update_proof_and_sign", time.Duration(lane.ServiceNS), 0, func() {
				s.net.send("OwnerResult", pid, orderPID, g, lane.Reply, func() { s.net.work(orderPID, "verify_receipts_and_mpt", time.Duration(lane.VerifyNS), 0, merged) })
			})
		})
	}
	s.net.drain()
	r.phase("owner_processing_and_coordination", &s.net, s.sample.MaterializedNS)

	s.net = networkFor(cfg)
	s.externalCheckpoint = true
	s.externalMeta = []byte(foliumTraceVersion)
	pub := &s.publication
	pub.receipts = map[int]bool{}
	for i := range pub.order {
		pub.order[i].prepares = map[int][]byte{}
		pub.order[i].commits = map[int][]byte{}
	}
	start := time.Now()
	raw, err := rlp.EncodeToBytes(foliumArchive{b.body, b.packets, b.rootNodes})
	if err != nil {
		return r, err
	}
	pub.slot.bundle = raw
	pub.slot.roots = [2]digest{digest(b.State), digest(b.Block)}
	// Both are native Keccak commitments. QC binds the body via the block ID.
	pub.slot.id = digest(b.Block)
	prep := time.Since(start) + time.Duration(b.SealNS)
	s.checkEvidence = func(pid int, next func()) {
		at := time.Now()
		var err error
		if pid >= orderPID {
			err = validateNativeBlock(b)
		} else {
			var a foliumArchive
			if err = rlp.DecodeBytes(pub.slot.bundle, &a); err == nil {
				err = a.verify(b, s.keys)
			}
		}
		if err != nil {
			s.err = err
			return
		}
		s.net.work(pid, "verify_native_checkpoint", time.Since(at), 0, next)
	}
	s.net.work(orderPID, "make_checkpoint", prep, 0, func() {
		for g := range storeReplicas {
			pid := storagePID + g
			s.net.send("Replicate", orderPID, pid, 0, len(raw)+96, func() { s.checkReplica(pid, func() { s.persist(pid) }) })
		}
		s.proposeSlot()
	})
	s.net.drain()
	if s.err != nil {
		return r, s.err
	}
	if s.sample.PublishedNS <= 0 {
		return r, fmt.Errorf("missing Folium publication")
	}
	r.phase("confirm_persist_publish", &s.net, s.sample.PublishedNS)
	state, err := replayFoliumFixture(&s.w, pub.slot.bundle)
	if err != nil {
		return r, err
	}
	r.Root = [2]digest{state.debits.nodes[1], state.credits.nodes[1]}
	if recovered != nil {
		*recovered = state
	}
	return r, nil
}
