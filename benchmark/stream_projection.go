package main

import (
	"crypto/ed25519"

	"vldb2027/benchmark/takeover"

	"golang.org/x/crypto/sha3"
)

// A signed report commits to its complete body and to one ordered projection
// per outgoing edge. Positions, consumer and producing task are fixed by the
// plan. Only the projection needed by this consumer travels with the proof.
type edgeReport struct {
	commitments []byte
	versions    [][]byte
}

func makeReport(t *loadTask, header []byte, values map[int]loadAccount) (edgeReport, digest, int) {
	return commitReport(t, header, values, true)
}

// Every signer and verifier hashes the same ordered slots. Only the
// designated sender needs to retain wire images of the openings.
func commitReport(t *loadTask, header []byte, values map[int]loadAccount, send bool) (edgeReport, digest, int) {
	r := edgeReport{commitments: make([]byte, 32, 32*(1+len(t.succ)))}
	h := keccak256(header)
	copy(r.commitments, h[:])
	hashed := len(header)
	if send {
		r.versions = make([][]byte, len(t.succ))
	}
	var slot [versionBytes]byte
	for edge, child := range t.succ {
		keys := t.exports[child]
		n := versionBytes * len(keys)
		if send {
			data := make([]byte, 0, n)
			for _, k := range keys {
				data = appendVersion(data, k, values[k])
			}
			r.versions[edge] = data
			d := keccak256(data)
			r.commitments = append(r.commitments, d[:]...)
		} else {
			stream := sha3.NewLegacyKeccak256()
			for _, k := range keys {
				stream.Write(appendVersion(slot[:0], k, values[k]))
			}
			r.commitments = stream.Sum(r.commitments)
		}
		hashed += n
	}
	return r, keccak256(r.commitments), hashed + len(r.commitments)
}

type versionDelivery struct {
	id                    digest
	commitments, versions []byte
	votes                 takeover.Proof
}

func proofSizeBytes(votes takeover.Proof) int {
	return len(votes) * (1 + ed25519.SignatureSize)
}

func (r versionDelivery) check(v takeover.Verifier, edge int, t *loadTask) (checkedTask, int) {
	data := r.versions
	if len(r.commitments) != 32*(1+len(t.succ)) || keccak256(r.commitments) != r.id ||
		keccak256(data) != digest(r.commitments[(edge+1)*32:][:32]) || !v.Verify(r.id, r.votes, nil) {
		panic("bad projected certificate")
	}
	c := checkedTask{id: r.id, values: map[int]loadAccount{}}
	slots := t.exports[t.succ[edge]]
	if len(data) != versionBytes*len(slots) {
		panic("wrong projection length")
	}
	for _, k := range slots {
		c.values[k] = readVersion(data[:versionBytes], k)
		data = data[versionBytes:]
	}
	return c, len(r.versions) + len(r.commitments)
}
