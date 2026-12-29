package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"fmt"
	"time"
)

// One already ordered window and one healthy primary in the next ordering slot.
// Each replica checks the same result set against its preprovisioned parent.
type checkpoint struct {
	roots  [2]digest
	id     digest
	bundle []byte
}
type orderReplica struct {
	accepted, prepared bool
	prepares, commits  map[int][]byte
}
type publication struct {
	slot     checkpoint
	order    [orderReplicas]orderReplica
	sentQC   bool
	receipts map[int]bool
}

func (s *distributedWindow) checkpointID(certs map[int]simCertificate, state *snapshot) (digest, float64) {
	b := append([]byte("checkpoint-v1"), state.debits.nodes[1][:]...)
	b = append(b, state.credits.nodes[1][:]...)
	// Calibrated packet costs are cached before this operation is timed.
	var baseline float64
	for task := range committees {
		data := certs[task].packet[signatureBytes:]
		h := packetDigest(s.w.scope, s.mode, task, data)
		b = append(b, h[:]...)
		baseline += s.cal.PacketNSByMaterial[len(data)]
	}
	return packetDigest(s.w.scope, s.mode, 0, b), baseline + s.cal.PacketNSByMaterial[len(b)]
}
func (s *distributedWindow) beginPublication() {
	pub := &s.publication
	pub.receipts = map[int]bool{}
	for i := range pub.order {
		pub.order[i].prepares = map[int][]byte{}
		pub.order[i].commits = map[int][]byte{}
	}
	s.cal.packetNS(len("checkpoint-v1") + 32*(2+committees))
	begin := time.Now()
	slot := &pub.slot
	var hashNS float64
	slot.roots = [2]digest{s.scratch.next.debits.nodes[1], s.scratch.next.credits.nodes[1]}
	slot.id, hashNS = s.checkpointID(s.stored, &s.scratch.next)
	for t := range committees {
		c := s.stored[t]
		slot.bundle = binary.BigEndian.AppendUint32(slot.bundle, uint32(len(c.packet)))
		for _, pid := range c.ids {
			slot.bundle = append(slot.bundle, byte(pid))
		}
		slot.bundle = append(slot.bundle, c.packet...)
	}
	s.net.work(storagePID, "make_checkpoint", time.Since(begin), hashNS, func() {
		for i := 1; i < storeReplicas; i++ {
			pid := storagePID + i
			s.net.send("Replicate", storagePID, pid, 0, 96+len(slot.bundle), func() {
				s.checkReplica(pid, func() { s.persist(pid) })
			})
		}
		s.net.send("RootRecord", storagePID, orderPID, 0, 96+len(slot.bundle), func() {
			s.checkReplica(orderPID, func() { s.proposeSlot() })
		})
		s.persist(storagePID)
	})
}
func (s *distributedWindow) checkReplica(pid int, next func()) {
	if s.checkEvidence != nil {
		s.checkEvidence(pid, next)
		return
	}
	slot := &s.publication.slot
	start := time.Now()
	data := slot.bundle
	certs := map[int]simCertificate{}
	for task := range committees {
		if len(data) < 4+quorum {
			s.err = fmt.Errorf("truncated checkpoint")
			return
		}
		size := int(binary.BigEndian.Uint32(data))
		data = data[4:]
		if size < signatureBytes || len(data) < quorum+size {
			s.err = fmt.Errorf("truncated result")
			return
		}
		c := simCertificate{}
		for i := range c.ids {
			c.ids[i] = int(data[i])
		}
		c.packet = data[quorum : quorum+size]
		data = data[quorum+size:]
		certs[task] = c
	}
	parse := time.Since(start)
	if len(data) != 0 {
		s.err = fmt.Errorf("unexpected checkpoint bytes")
		return
	}
	_, raw, base, err := s.verifyInstall(certs, s.replicaScratch)
	if err != nil {
		s.err = err
		return
	}
	start = time.Now()
	state := &s.replicaScratch.next
	id, extra := s.checkpointID(certs, state)
	if id != slot.id || state.debits.nodes[1] != slot.roots[0] || state.credits.nodes[1] != slot.roots[1] {
		s.err = fmt.Errorf("checkpoint root or manifest mismatch")
		return
	}
	s.net.work(pid, "replica_verify_checkpoint", parse+raw+time.Since(start), base+extra, next)
}

func (s *distributedWindow) persist(pid int) {
	start := time.Now()
	slot := &s.publication.slot
	// A complete, length-delimited recovery entry. Local logs exist before the run.
	meta := s.externalMeta
	if !s.externalCheckpoint {
		meta = scopeMaterial(&s.w, &s.plan)
	}
	entry := binary.BigEndian.AppendUint32(nil, 0)
	entry = append(entry, byte(s.mode))
	entry = binary.BigEndian.AppendUint32(entry, uint32(len(meta)))
	entry = append(entry, meta...)
	entry = append(entry, slot.id[:]...)
	for _, root := range slot.roots {
		entry = append(entry, root[:]...)
	}
	entry = append(entry, slot.bundle...)
	binary.BigEndian.PutUint32(entry, uint32(len(entry)-4))
	file := s.replicaFiles[pid-storagePID]
	if _, err := file.Write(entry); err != nil {
		s.err = err
		return
	}
	if err := file.Sync(); err != nil {
		s.err = err
		return
	}
	sig := s.signRecord(pid, "durable")
	s.net.work(pid, "persist_and_sign", time.Since(start), 0, func() {
		s.net.send("Receipt", pid, publisherPID, 0, 32+len(sig), func() {
			s.verifyRecord(publisherPID, pid, "durable", sig, func() {
				s.publication.receipts[pid] = true
				if len(s.publication.receipts) == 2 {
					s.sample.DurableNS = s.net.now
					s.tryPublish()
				}
			})
		})
	})
}
func (s *distributedWindow) signRecord(pid int, phase string) []byte {
	msg := append([]byte(phase), s.publication.slot.id[:]...)
	return ed25519.Sign(s.keys[pid], msg)
}
func (s *distributedWindow) verifyRecord(at, pid int, phase string, sig []byte, next func()) {
	start := time.Now()
	msg := append([]byte(phase), s.publication.slot.id[:]...)
	public := ed25519.PublicKey(s.keys[pid][ed25519.SeedSize:])
	if !ed25519.Verify(public, msg, sig) {
		s.err = fmt.Errorf("incorrect %s vote from %d", phase, pid)
		return
	}
	s.net.work(at, "verify_"+phase, time.Since(start), 0, next)
}
func (s *distributedWindow) proposeSlot() {
	start := time.Now()
	sig := s.signRecord(orderPID, "preprepare")
	s.net.work(orderPID, "sign_preprepare", time.Since(start), 0, func() {
		s.publication.order[0].accepted = true
		s.advanceSlot(0)
		for i := 1; i < orderReplicas; i++ {
			pid := orderPID + i
			size := len(s.publication.slot.bundle)
			if s.nativeBlock != nil {
				size = s.nativeBlock.BodyBytes
			}
			s.net.send("PrePrepare", orderPID, pid, 0, 96+len(sig)+size, func() {
				s.verifyRecord(pid, orderPID, "preprepare", sig, func() {
					s.checkReplica(pid, func() {
						s.publication.order[i].accepted = true
						s.orderVote(i, "prepare")
						s.advanceSlot(i)
					})
				})
			})
		}
	})
}
func (s *distributedWindow) orderVote(i int, phase string) {
	pid := orderPID + i
	start := time.Now()
	sig := s.signRecord(pid, phase)
	s.net.work(pid, "sign_"+phase, time.Since(start), 0, func() {
		for j := range orderReplicas {
			at := orderPID + j
			s.net.send(phase, pid, at, 0, 32+len(sig), func() {
				s.verifyRecord(at, pid, phase, sig, func() {
					r := &s.publication.order[j]
					if phase == "prepare" {
						r.prepares[pid] = sig
					} else {
						r.commits[pid] = sig
					}
					s.advanceSlot(j)
				})
			})
		}
	})
}
func (s *distributedWindow) advanceSlot(i int) {
	pub := &s.publication
	r := &pub.order[i]
	if r.accepted && !r.prepared && len(r.prepares) >= orderQuorum-1 {
		r.prepared = true
		s.orderVote(i, "commit")
	}
	if i != 0 || !r.prepared || len(r.commits) < orderQuorum || pub.sentQC {
		return
	}
	pub.sentQC = true
	var proof []byte
	for j := range orderReplicas {
		pid := orderPID + j
		if sig, ok := r.commits[pid]; ok {
			proof = append(proof, byte(pid))
			proof = append(proof, sig...)
		}
		if len(proof) == orderQuorum*(1+ed25519.SignatureSize) {
			break
		}
	}
	target := publisherPID
	if s.localQC {
		target = orderPID
	}
	s.net.send("RootConfirmation", orderPID, target, 0, 32+len(proof), func() {
		start := time.Now()
		reader := bytes.NewReader(proof)
		seen := map[byte]bool{}
		for range orderQuorum {
			id, err := reader.ReadByte()
			if err != nil || int(id) < orderPID || int(id) >= orderPID+orderReplicas || seen[id] {
				s.err = fmt.Errorf("invalid commit quorum")
				return
			}
			seen[id] = true
			var sig [ed25519.SignatureSize]byte
			if n, _ := reader.Read(sig[:]); n != len(sig) || !ed25519.Verify(ed25519.PublicKey(s.keys[id][ed25519.SeedSize:]), append([]byte("commit"), pub.slot.id[:]...), sig[:]) {
				s.err = fmt.Errorf("invalid commit proof")
				return
			}
		}
		s.net.work(target, "verify_root_confirmation", time.Since(start), 0, func() { s.sample.ConfirmedNS = s.net.now; s.tryPublish() })
	})
}
func (s *distributedWindow) tryPublish() {
	if s.sample.ConfirmedNS > 0 && s.sample.DurableNS > 0 {
		s.sample.PublishedNS = max(s.sample.ConfirmedNS, s.sample.DurableNS)
	}
}
