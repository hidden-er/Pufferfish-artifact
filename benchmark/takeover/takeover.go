// Package takeover authorizes one replacement roster per immutable DAG task.
// The adapter supplies opaque task and result commitments and checks payloads.
package takeover

import (
	"crypto/ed25519"
	"encoding/binary"
	"errors"
)

type ID = [32]byte
type Roster map[int]ed25519.PublicKey
type Proof map[int][]byte

// Member IDs and public keys must both be distinct. The adapter supplies the
// trusted roster, never a roster chosen by the sender of a certificate.
func (r Roster) Verify(msg []byte, votes Proof, need int) bool {
	if need <= 0 || len(votes) < need {
		return false
	}
	used := map[string]bool{}
	for member, sig := range votes {
		k := r[member]
		if len(k) != ed25519.PublicKeySize || used[string(k)] || !ed25519.Verify(k, msg, sig) {
			return false
		}
		used[string(k)] = true
	}
	return true
}

type Task struct {
	Scope  ID
	Backup uint32
}

func (t Task) Grant() []byte {
	buf := append([]byte("takeover/grant/1"), t.Scope[:]...)
	return binary.BigEndian.AppendUint32(buf, t.Backup)
}

func (t Task) Suggest() []byte { return append([]byte("suggest/"), t.Grant()...) }

// The fixed grant is the canonical reference. Replacing its proof never
// changes this message or the result used as an input to a downstream task.
func (t Task) Vote(result ID, backup bool) []byte {
	msg := append([]byte("task/primary/"), t.Scope[:]...)
	if backup {
		msg = append([]byte("task/recovery/"), t.Grant()...)
	}
	return append(msg, result[:]...)
}

type Verifier struct {
	Task
	Primary, Replacement, Authority Roster
	Threshold, ControlThreshold     int
}

func (v Verifier) Verify(result ID, votes, grant Proof) bool {
	if grant == nil {
		return v.Primary.Verify(v.Vote(result, false), votes, v.Threshold)
	}
	return v.Authority.Verify(v.Grant(), grant, v.ControlThreshold) &&
		v.Replacement.Verify(v.Vote(result, true), votes, v.Threshold)
}

type Progress struct {
	authorized, seen, frozen bool
	id                       ID
}

// Authorize is called by the ordered log after validating the committed slot.
func (p *Progress) Authorize() bool {
	if p.authorized || p.frozen {
		return false
	}
	p.authorized = true
	return true
}

func (p *Progress) AcceptVerified(id ID) (bool, error) {
	if p.seen && p.id != id {
		p.frozen = true
	}
	if p.frozen {
		return false, errors.New("conflicting certified result")
	}
	if p.seen {
		return false, nil
	}
	p.seen, p.id = true, id
	return true, nil
}

type Evidence uint8

const (
	Complete       Evidence = iota
	CertifiedValue          // attachment can be rebuilt without re-executing parents
	DigestOnly              // reconstruct and match the old certificate
	Missing                 // execute and certify in the authorized view
)

type Step struct {
	Task int
	Need Evidence
}

// Repair walks to the first usable authenticated value on each incoming path.
// The caller provides topologically numbered tasks and verified local evidence.
func Repair(target int, parents func(int) []int, state func(int) Evidence) []Step {
	visited := map[int]bool{}
	var steps []Step
	var visit func(int)
	visit = func(i int) {
		if visited[i] {
			return
		}
		visited[i] = true
		need := state(i)
		if need == Complete || i != target && need == CertifiedValue {
			return
		}
		if need != CertifiedValue {
			for _, p := range parents(i) {
				if p < 0 || p >= i {
					panic("invalid task DAG")
				}
				visit(p)
			}
		}
		steps = append(steps, Step{i, need})
	}
	visit(target)
	return steps
}
