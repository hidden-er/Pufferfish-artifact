package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"fmt"
	"time"
)

// Benchmark topology: one sending range per committee and one receiving partition.
// The same address map and opening snapshot apply to all three systems.
const receiverGroup = committees

func ownerPID(group int) int {
	if group == receiverGroup {
		return publisherPID + 1
	}
	return group * members
}

type ownerEntry struct {
	task, offset int
	tx           transfer
	value        uint64
}
type ownerOutput struct {
	group      int
	body       []byte
	ids        []int
	signatures [][]byte
}
type ownerRun struct {
	ownerViews   [committees + 1][members]hashes
	prefetchedNS int64
	*distributedWindow
	cfg        deployment
	folium     bool
	batches    [committees + 1][]ownerEntry
	outputs    [committees + 1]ownerOutput
	received   int
	roots      [2]digest
	groupRoots [committees + 1]digest
}

func txRecord(row ownerEntry) []byte {
	b := binary.BigEndian.AppendUint16(nil, uint16(row.task))
	b = binary.BigEndian.AppendUint16(b, uint16(row.offset))
	b = binary.BigEndian.AppendUint16(b, uint16(row.tx.payer))
	return binary.BigEndian.AppendUint16(b, uint16(row.tx.recipient))
}
func (o *ownerRun) treeFor(g int) (*tree, int) {
	if g == receiverGroup {
		return &o.w.initial.credits, 1
	}
	return &o.w.initial.debits, fixtureWidth + g
}
func (o *ownerRun) route() error {
	for t, txs := range o.w.tasks {
		var material []byte
		if !o.folium {
			c := o.stored[t]
			if err := c.verify(&o.w, t, batchUpdate, o.keys); err != nil {
				return err
			}
			material = c.packet[signatureBytes:]
			if len(material) != len(txs)*writeBytes {
				return fmt.Errorf("bad write list")
			}
		}
		for i, tx := range txs {
			e := ownerEntry{task: t, offset: i, tx: tx}
			if !o.folium {
				row := material[i*writeBytes:]
				if int(binary.BigEndian.Uint16(row)) != tx.payer || int(binary.BigEndian.Uint16(row[2:])) != tx.recipient {
					return fmt.Errorf("wrong execution key")
				}
				e.value = binary.BigEndian.Uint64(row[4:])
			}
			o.batches[t] = append(o.batches[t], e)
			if !o.folium {
				e.value = binary.BigEndian.Uint64(material[i*writeBytes+12:])
			}
			o.batches[receiverGroup] = append(o.batches[receiverGroup], e)
		}
	}
	return nil
}
func (o *ownerRun) localResult(g, member int) ([]byte, int, int) {
	old, pos := o.treeFor(g)
	view := old.nodes
	if !o.folium {
		view = o.ownerViews[g][member]
	}
	change := newChanges(len(old.values))
	body := make([]byte, 0, 64+len(o.batches[g])*40)
	body = append(body, view[pos][:]...)
	body = append(body, make([]byte, 32)...)
	for _, e := range o.batches[g] {
		key := e.tx.payer
		if g == receiverGroup {
			key = e.tx.recipient
		}
		value := e.value
		if o.folium {
			value = old.values[key] // positive source funds and unique keys in the external experiment
			if g == receiverGroup {
				value++
			} else {
				value--
			}
			id := keccak256(append(txRecord(e), 1))
			body = append(body, id[:]...)
			body = binary.BigEndian.AppendUint64(body, value)
		}
		change.put(key, value)
	}
	next := make(hashes, len(old.nodes))
	root, n := change.rebuild(pos, view, next)
	copy(body[32:64], root[:])
	for p := pos; p > 1; p /= 2 {
		body = append(body, view[p^1][:]...)
	}
	return body, len(o.batches[g]), n
}
func (o *ownerRun) execute(g, member int) {
	pid := ownerPID(g) + member
	start := time.Now()
	body, leaves, n := o.localResult(g, member)
	d := packetDigest(o.w.scope, batchUpdate, g, body)
	sig := ed25519.Sign(o.keys[pid], d[:])
	raw := time.Since(start)
	base := o.cal.treeNS(leaves, n-leaves) + o.cal.packetNS(len(body))
	if o.folium {
		base += float64(leaves) * txIDHashNS
	}
	replyBytes := len(body) + len(sig) + 1

	o.net.work(pid, "owner_execute_update", raw, base, func() {
		o.net.send("OwnerResult", pid, orderPID, g, replyBytes, func() {
			begin := time.Now()
			d := packetDigest(o.w.scope, batchUpdate, g, body)
			if !ed25519.Verify(ed25519.PublicKey(o.keys[pid][32:]), d[:], sig) {
				o.err = fmt.Errorf("invalid owner vote")
				return
			}
			out := &o.outputs[g]
			elapsed := time.Since(begin)

			o.net.work(orderPID, "verify_owner_result", elapsed, o.cal.packetNS(len(body)), func() {
				if len(out.ids) == 0 {
					out.group = g
					out.body = body
				}
				if !bytes.Equal(out.body, body) {
					o.err = fmt.Errorf("inconsistent owner votes")
					return
				}
				out.ids = append(out.ids, pid)
				out.signatures = append(out.signatures, sig)
				required := quorum
				if o.folium {
					required = 1
				}
				if len(out.ids) == required {
					o.received++
					if o.received == len(o.outputs) {
						o.combine()
					}
				}
			})
		})
	})
}
func (o *ownerRun) combine() {
	begin := time.Now()
	var matched [][]byte
	if o.folium {
		matched = make([][]byte, committees*o.cfg.Span)
	}
	oldParents := 0
	for g, out := range o.outputs {
		tree, pos := o.treeFor(g)
		data := out.body
		oldRoot := digest(data[:32])
		o.groupRoots[g] = digest(data[32:64])
		data = data[64:]
		if o.folium {
			for _, e := range o.batches[g] {
				idx := e.task*o.cfg.Span + e.offset
				if g != receiverGroup {
					matched[idx] = data[:32]
				} else if !bytes.Equal(matched[idx], data[:32]) {
					o.err = fmt.Errorf("cross-follower execution hash mismatch")
					return
				}
				data = data[40:]
			}
		}
		for p := pos; p > 1; p /= 2 {
			sibling := digest(data[:32])
			data = data[32:]
			if p%2 == 0 {
				oldRoot = parentHash(oldRoot, sibling)
			} else {
				oldRoot = parentHash(sibling, oldRoot)
			}
			oldParents++
		}
		if oldRoot != tree.nodes[1] || len(data) != 0 {
			o.err = fmt.Errorf("invalid partition proof")
			return
		}
	}
	var front [2 * fixtureWidth]digest
	copy(front[fixtureWidth:], o.w.initial.debits.nodes[fixtureWidth:2*fixtureWidth])
	copy(front[fixtureWidth:], o.groupRoots[:committees])
	for p := fixtureWidth - 1; p >= 1; p-- {
		front[p] = parentHash(front[2*p], front[2*p+1])
	}
	o.roots = [2]digest{front[1], o.groupRoots[receiverGroup]}
	elapsed := time.Since(begin)
	o.net.work(orderPID, "match_and_merge", elapsed, o.cal.treeNS(0, fixtureWidth-1+oldParents), func() { o.sample.MaterializedNS = o.net.now })
}
func (o *ownerRun) dispatch() {
	for g, rows := range o.batches {
		count := members
		kind := "DistributeKV"
		unit := 10 // uint16 key + uint64 value
		if o.folium {
			count = 1
			kind = "Subtransactions"
			unit = 8
		}
		for m := range count {
			pid := ownerPID(g) + m
			size := len(rows) * unit
			o.net.send(kind, orderPID, pid, g, size, func() { o.execute(g, m) })
		}
	}
}

// The next ESC can prefetch one batched old-state proof per member as soon as
// the ordered access list is known, concurrently with transaction execution.
func (o *ownerRun) prefetch() {
	for g := 0; g <= receiverGroup; g++ {
		tree, _ := o.treeFor(g)
		touched := newChanges(len(tree.values))
		if g == receiverGroup {
			for _, batch := range o.w.tasks {
				for _, tx := range batch {
					touched.put(tx.recipient, 0)
				}
			}
		} else {
			for _, tx := range o.w.tasks[g] {
				touched.put(tx.payer, 0)
			}
		}
		for m := range members {
			pid := ownerPID(g) + m
			o.net.send("GetOwnerProof", pid, storagePID, g, 0, func() {
				begin := time.Now()
				var data []byte
				var encode func(int)
				encode = func(p int) {
					if !touched.touched[p] {
						data = append(data, tree.nodes[p][:]...)
						return
					}
					if p >= len(tree.values) {
						data = binary.BigEndian.AppendUint64(data, tree.values[p-len(tree.values)])
						return
					}
					encode(2 * p)
					encode(2*p + 1)
				}
				encode(1)
				o.net.work(storagePID, "open_owner_proof", time.Since(begin), 0, func() {
					o.net.send("OwnerProof", storagePID, pid, g, len(data), func() {
						begin := time.Now()
						view := make(hashes, len(tree.nodes))
						at, nl, np := 0, 0, 0
						var decode func(int)
						decode = func(p int) {
							if !touched.touched[p] {
								copy(view[p][:], data[at:at+32])
								at += 32
								return
							}
							if p >= len(tree.values) {
								view[p] = leafHash(binary.BigEndian.Uint64(data[at:]))
								at += 8
								nl++
								return
							}
							decode(2 * p)
							decode(2*p + 1)
							view[p] = parentHash(view[2*p], view[2*p+1])
							np++
						}
						decode(1)
						if at != len(data) || view[1] != tree.nodes[1] {
							o.err = fmt.Errorf("owner proof mismatch")
							return
						}
						o.net.work(pid, "verify_owner_proof", time.Since(begin), o.cal.treeNS(nl, np), func() { o.ownerViews[g][m] = view; o.prefetchedNS = max(o.prefetchedNS, o.net.now) })
					})
				})
			})
		}
	}
}
