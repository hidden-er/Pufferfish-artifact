package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"fmt"
	"testing"
	"time"
)

// Start at the point where the producer's verified logical outputs are
// immutable. This is the original packet tail, checked against executeTask.
func sealProducer(w *window, taskPlan *taskPlan, writes []byte, keys *signer, scratch *taskScratch) []byte {
	packet := make([]byte, signatureBytes, signatureBytes+materialSize(taskPlan, len(w.tasks[0])))
	packet = append(packet, writes...)
	old := w.initial.credits.nodes
	for _, pos := range taskPlan.roots {
		scratch.credits.rebuild(pos, old, scratch.next)
		packet = binary.BigEndian.AppendUint16(packet, uint16(pos))
		packet = append(packet, old[pos][:]...)
		packet = append(packet, scratch.next[pos][:]...)
	}
	for _, pos := range taskPlan.nodes {
		packet = binary.BigEndian.AppendUint16(packet, uint16(pos))
		packet = append(packet, scratch.next[pos][:]...)
	}
	d := packetDigest(w.scope, spliceSubtrees, 0, packet[signatureBytes:])
	for member, key := range keys.private {
		copy(packet[member*ed25519.SignatureSize:], ed25519.Sign(key, d[:]))
	}
	return packet
}

// The successor reads exact producer versions and verifies proofs for stable
// limits in the original snapshot. Its outputs are in a separate subtree.
func prepareLimits(w *window, producerWrites []byte, limitOffset, count int) []uint64 {
	limits := make([]uint64, count)
	debits := &w.initial.debits
	for i := range limits {
		key := limitOffset + i
		previous := debits.open(key)
		if !previous.verify(key, len(debits.values), debits.nodes[1], nil) {
			panic("invalid account limit")
		}
		record := producerWrites[i*writeBytes : (i+1)*writeBytes]
		if int(binary.BigEndian.Uint16(record[2:])) != i {
			panic("incorrect predecessor position")
		}
		limits[i] = binary.BigEndian.Uint64(record[12:]) * previous.value
	}
	return limits
}

func BenchmarkHandoffDependency(b *testing.B) {
	for _, load := range []struct{ producer, successor int }{{64, 64}, {1024, 128}, {2048, 256}} {
		span, count := load.producer, load.successor
		b.Run(fmt.Sprintf("producer=%d/successor=%d", span, count), func(b *testing.B) {
			w := makeWindow(workload{span, span}, false)
			p := planSubtrees(&w)
			taskPlan := &p.tasks[0]
			leaves := len(w.initial.credits.values)
			keys := benchmarkKeys()
			scratch := newTaskScratch(leaves)
			original := executeTask(&w, 0, spliceSubtrees, taskPlan, &keys[0], &scratch).packet
			writes := original[signatureBytes : signatureBytes+span*writeBytes]
			if !bytes.Equal(original, sealProducer(&w, taskPlan, writes, &keys[0], &scratch)) {
				b.Fatal("fixture differs from the unchanged producer packet")
			}
			storage := newCollected(leaves)
			next := snapshot{debits: emptyTree(leaves), credits: emptyTree(leaves)}
			// Install the producer subtree and rebuild only the remaining
			// successor and shared ancestors at the storage endpoint.
			p.cut = make([]bool, 2*leaves)
			for _, root := range taskPlan.roots {
				p.cut[root] = true
			}
			wantDebits := append([]uint64(nil), w.initial.debits.values...)
			wantCredits := append([]uint64(nil), w.initial.credits.values...)
			for i := range span {
				wantDebits[i]--
				wantCredits[i]++
			}
			for i := range count {
				wantCredits[span+i] = wantCredits[i] * w.initial.debits.values[span+i]
			}
			want := snapshot{debits: treeFromValues(wantDebits), credits: treeFromValues(wantCredits)}
			type prepared struct {
				values []uint64
				at     time.Duration
			}
			hits := 0
			raw, base := make([]float64, 0, b.N), make([]float64, 0, b.N)
			b.ResetTimer()
			for pair := range b.N {
				var rawNS [2]float64
				for offset := range rawNS {
					mode := (pair + offset) % 2
					clear(storage.debits.touched)
					clear(storage.credits.touched)
					var ready chan prepared
					start := time.Now()
					if mode == 1 {
						ready = make(chan prepared, 1)
						go func() {
							certificate := signHandoff(w.scope, 0, writes, &keys[0])
							_, valid := readHandoff(&w, 0, 0, 0, &keys[0], writes, &certificate)
							result := prepared{}
							if valid {
								result.values = prepareLimits(&w, writes, span, count)
							}
							result.at = time.Since(start)
							ready <- result
						}()
					}
					packet := sealProducer(&w, taskPlan, writes, &keys[0], &scratch)
					if err := storage.verifyPacket(&w, 0, spliceSubtrees, taskPlan, &keys[0], packet); err != nil {
						b.Fatal(err)
					}
					gate := time.Since(start)
					acceptedWrites := packet[signatureBytes : signatureBytes+len(writes)]
					var early prepared
					var received bool
					select {
					case early = <-ready:
						received = true
					default:
					}
					limits := early.values
					if early.at <= gate && limits != nil && bytes.Equal(writes, acceptedWrites) {
						hits++
					} else {
						limits = prepareLimits(&w, acceptedWrites, span, count)
					}

					next.debits.copyFrom(&w.initial.debits)
					next.credits.copyFrom(&w.initial.credits)
					for _, pos := range taskPlan.nodes {
						next.credits.nodes[pos] = storage.newNodes[pos]
					}
					for i := range span {
						next.debits.values[i] = storage.debits.values[i]
						next.credits.values[i] = storage.credits.values[i]
					}
					for i, value := range limits {
						storage.credits.put(span+i, value)
						next.credits.values[span+i] = value
					}
					storage.debits.rebuild(1, w.initial.debits.nodes, next.debits.nodes)
					p.composeMixed(1, &storage.credits, next.credits.nodes)
					rawNS[mode] = float64(time.Since(start))
					if ready != nil && !received {
						early = <-ready
					}
					if mode == 1 && early.values == nil {
						b.Fatal("invalid auxiliary result certificate")
					}
					if !next.equal(&want) {
						b.Fatal("new state differs from the serial reference")
					}
				}
				micro := float64(time.Microsecond)
				base = append(base, rawNS[0]/micro)
				raw = append(raw, (rawNS[1]-rawNS[0])/micro)
			}
			b.StopTimer()
			b.ReportMetric(distribution(base).P50, "base-P50-us")
			b.ReportMetric(distribution(raw).P50, "raw-delta-P50-us")

			b.ReportMetric(distribution(raw).P95, "raw-delta-P95-us")
			b.ReportMetric(100*float64(hits)/float64(b.N), "reuse-percent")
		})
	}
}
