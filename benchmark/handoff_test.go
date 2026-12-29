package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"fmt"
	"slices"
	"testing"
	"time"
)

// This experimental message has a separate signing domain. The original
// benchmark executable and its full packets do not use it.
const handoffResultMode mode = 255

type handoffCertificate [signatureBytes]byte

func signHandoff(scope digest, task int, writes []byte, keys *signer) handoffCertificate {
	d := packetDigest(scope, handoffResultMode, task, writes)
	var certificate handoffCertificate
	for member, key := range keys.private {
		copy(certificate[member*ed25519.SignatureSize:], ed25519.Sign(key, d[:]))
	}
	return certificate
}

// record is the plan's exact producer position, not a lookup for the latest
// value of key. The benchmark's write records contain two separate trees.
func readHandoff(w *window, task, record, key int, keys *signer, writes []byte, certificate *handoffCertificate) (uint64, bool) {
	if task < 0 || task >= len(w.tasks) || record < 0 || record >= len(w.tasks[task]) ||
		len(writes) != len(w.tasks[task])*writeBytes || w.tasks[task][record].recipient != key {
		return 0, false
	}
	row := writes[record*writeBytes : (record+1)*writeBytes]
	if int(binary.BigEndian.Uint16(row[2:])) != key {
		return 0, false
	}
	d := packetDigest(w.scope, handoffResultMode, task, writes)
	for member, key := range keys.public {
		offset := member * ed25519.SignatureSize
		if !ed25519.Verify(key, d[:], certificate[offset:offset+ed25519.SignatureSize]) {
			return 0, false
		}
	}
	return binary.BigEndian.Uint64(row[12:]), true
}

type preparedHandoff struct {
	input, output uint64
}

func finishHandoff(verifiedInput uint64, prepared *preparedHandoff) (uint64, bool) {
	if prepared != nil && prepared.input == verifiedInput {
		return prepared.output, true
	}
	return verifiedInput + 7, false
}

func TestHandoffUsesOriginalPacketForCommit(t *testing.T) {
	w := makeWindow(original, false)
	p := planSubtrees(&w)
	keys := benchmarkKeys()
	scratch := newTaskScratch(len(w.initial.credits.values))
	before := executeTask(&w, 0, spliceSubtrees, &p.tasks[0], &keys[0], &scratch)
	writes := bytes.Clone(before.packet[signatureBytes : signatureBytes+writeBytes*len(w.tasks[0])])
	cert := signHandoff(w.scope, 0, writes, &keys[0])
	key := w.tasks[0][1].recipient
	early, ok := readHandoff(&w, 0, 1, key, &keys[0], writes, &cert)
	if !ok {
		t.Fatal("rejected certified predecessor version")
	}

	// A synthetic dependent transaction can prepare its result in private.
	// The original full packet still has to open the commit gate.
	prepared := preparedHandoff{input: early, output: early + 7}
	after := executeTask(&w, 0, spliceSubtrees, &p.tasks[0], &keys[0], &scratch)
	if !bytes.Equal(before.packet, after.packet) {
		t.Fatal("handoff changed the original signed packet")
	}
	storage := newCollected(len(w.initial.credits.values))
	if err := storage.verifyPacket(&w, 0, spliceSubtrees, &p.tasks[0], &keys[0], after.packet); err != nil {
		t.Fatal(err)
	}
	verified := storage.credits.values[key]
	for _, scenario := range []struct {
		name     string
		prepared *preparedHandoff
		reused   bool
	}{
		{"ready", &prepared, true},
		{"unavailable", nil, false},
		{"different input", &preparedHandoff{input: verified + 1, output: verified + 8}, false},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			result, reused := finishHandoff(verified, scenario.prepared)
			if result != verified+7 || reused != scenario.reused {
				t.Fatal("incorrect result or fallback from prepared inputs")
			}
		})
	}

	for _, scenario := range []struct {
		name   string
		change func(*window, []byte, *handoffCertificate)
	}{
		{"modified output", func(_ *window, data []byte, _ *handoffCertificate) { data[writeBytes+19] ^= 1 }},
		{"duplicate signer", func(_ *window, _ []byte, proof *handoffCertificate) {
			copy(proof[ed25519.SignatureSize:], proof[:ed25519.SignatureSize])
		}},
		{"another context", func(window *window, _ []byte, _ *handoffCertificate) { window.scope[0] ^= 1 }},
		{"full packet signatures in result domain", func(_ *window, _ []byte, proof *handoffCertificate) {
			copy(proof[:], before.packet[:signatureBytes])
		}},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			other, data, proof := w, bytes.Clone(writes), cert
			scenario.change(&other, data, &proof)
			if _, ok := readHandoff(&other, 0, 1, key, &keys[0], data, &proof); ok {
				t.Fatal("accepted invalid handoff")
			}
		})
	}
	if _, ok := readHandoff(&w, 0, 0, key, &keys[0], writes, &cert); ok {
		t.Fatal("accepted the wrong planned producer position")
	}
	wrongDomain := bytes.Clone(after.packet)
	copy(wrongDomain[:signatureBytes], cert[:])
	if err := storage.verifyPacket(&w, 0, spliceSubtrees, &p.tasks[0], &keys[0], wrongDomain); err == nil {
		t.Fatal("accepted a result-only certificate for storage")
	}
}

func BenchmarkHandoffCertificate(b *testing.B) {
	for _, span := range []int{64, 1024} {
		w := makeWindow(workload{span, span}, false)
		p := planSubtrees(&w)
		keys := benchmarkKeys()
		scratch := newTaskScratch(len(w.initial.credits.values))
		full := executeTask(&w, 0, spliceSubtrees, &p.tasks[0], &keys[0], &scratch).packet
		writes := full[signatureBytes : signatureBytes+span*writeBytes]
		key := w.tasks[0][0].recipient
		b.Run(fmt.Sprintf("records=%d", span), func(b *testing.B) {
			b.ResetTimer()
			for range b.N {
				cert := signHandoff(w.scope, 0, writes, &keys[0])
				if _, ok := readHandoff(&w, 0, 0, key, &keys[0], writes, &cert); !ok {
					b.Fatal("invalid locally produced certificate")
				}
			}
			b.StopTimer()
			b.ReportMetric(float64(signatureBytes+len(writes)), "payload-B/op")
		})
	}
}

// Probe shared CPU interference with one additional certificate during every
// window. The side work does not change when any task becomes runnable.
func BenchmarkHandoffPrimaryContention(b *testing.B) {
	const span = 256
	load := workload{span, span}
	w := makeWindowLayout(load, committees/2)
	keys, scratch := benchmarkKeys(), newWorkspace(load.leaves())
	p := planSubtrees(&w)
	full := executeTask(&w, 0, spliceSubtrees, &p.tasks[0], &keys[0], &scratch.tasks[0]).packet
	writes := full[signatureBytes : signatureBytes+span*writeBytes]
	calibration := calibrateHash()
	costs, err := calibratePlacement(&calibration)
	if err != nil {
		b.Fatal(err)
	}
	reference := serialReference(&w)
	for _, variant := range []struct {
		name string
		mode mode
	}{{"static", spliceSubtrees}, {"adaptive", adaptivePrefixUpdate}} {
		b.Run(variant.name, func(b *testing.B) {
			baseline := make([]float64, 0, b.N)
			deltas := make([]float64, 0, b.N)
			b.ResetTimer()
			for range b.N {
				var windows [2]runStats
				for offset := range windows {
					path := (len(baseline) + offset) % 2
					var finished chan bool
					if path == 1 {
						finished = make(chan bool, 1)
						go func() {
							cert := signHandoff(w.scope, 0, writes, &keys[0])
							_, valid := readHandoff(&w, 0, 0, w.tasks[0][0].recipient, &keys[0], writes, &cert)
							finished <- valid
						}()
					}
					stats, err := runWindowWithPolicy(&w, variant.mode, &keys, &scratch, &costs)
					if err != nil || !scratch.next.equal(&reference) || (finished != nil && !<-finished) {
						b.Fatalf("window or certificate failed validation: %v", err)
					}
					windows[path] = stats
				}
				without, with := windows[0], windows[1]
				if without.boundaries != with.boundaries || without.wireBytes != with.wireBytes ||
					without.workerHashes != with.workerHashes || without.storageHashes != with.storageHashes ||
					!slices.Equal(without.workerNodes[:], with.workerNodes[:]) {
					b.Fatal("auxiliary work changed the original window work")
				}
				baseline = append(baseline, float64(without.elapsed)/float64(time.Microsecond))
				deltas = append(deltas, float64(with.elapsed-without.elapsed)/float64(time.Microsecond))
			}
			b.StopTimer()
			delta := distribution(deltas)
			b.ReportMetric(distribution(baseline).P50, "baseline-P50-us")
			b.ReportMetric(delta.P50, "paired-delta-P50-us")
			b.ReportMetric(delta.P95, "paired-delta-P95-us")
		})
	}
}
