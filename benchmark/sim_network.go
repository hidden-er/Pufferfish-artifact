package main

import (
	"container/heap"
	"encoding/binary"
	"math"
	"time"
)

// Virtual time is integral nanoseconds. Equal-time events retain insertion order.
type scheduledEvent struct {
	at, sequence int64
	run          func()
}
type eventQueue []scheduledEvent

func (q eventQueue) Len() int { return len(q) }
func (q eventQueue) Less(i, j int) bool {
	return q[i].at < q[j].at || q[i].at == q[j].at && q[i].sequence < q[j].sequence
}
func (q eventQueue) Swap(i, j int) { q[i], q[j] = q[j], q[i] }
func (q *eventQueue) Push(x any)   { *q = append(*q, x.(scheduledEvent)) }
func (q *eventQueue) Pop() any {
	last := len(*q) - 1
	x := (*q)[last]
	(*q)[last] = scheduledEvent{}
	*q = (*q)[:last]
	return x
}

type cpuSample struct {
	Stage                                             string
	Node                                              int
	ReadyNS, StartNS, RawNS, HashBaselineNS, FinishNS int64
}
type messageSample struct {
	Kind                       string
	From, To, Task, Bytes      int
	ReadyNS, SendNS, ArrivalNS int64
}
type simNetwork struct {
	transportSelf                bool
	framedProposals              bool
	cpuFree                      map[int]int64
	bps, storageBPS, propagation int64
	resources                    *loadResources
	queue                        eventQueue
	now, sequence                int64
	rxFree                       map[int]int64
	free                         map[int]int64
	cpu                          []cpuSample
	messages                     []messageSample
}

func (n *simNetwork) at(at int64, run func()) {
	n.sequence++
	heap.Push(&n.queue, scheduledEvent{at, n.sequence, run})
}
func (n *simNetwork) drain() {
	for len(n.queue) > 0 {
		e := heap.Pop(&n.queue).(scheduledEvent)
		n.now = e.at
		e.run()
	}
}

// Each source shares its egress across destinations. Locally produced votes use no link.
func (n *simNetwork) send(kind string, from, to, task, payload int, deliver func()) {
	if from == to && !(n.transportSelf && (kind == "PrePrepare" || kind == "prepare" || kind == "commit")) {
		n.at(n.now, deliver)
		return
	}
	// Poros Message.proto fields type, id (32-byte window scope + 1 task byte),
	// sender and data, plus the four-byte big-endian TCP length prefix.
	var tmp [10]byte
	field := func(size int) int { return 1 + binary.PutUvarint(tmp[:], uint64(size)) + size }
	size := 4 + field(len(kind)) + field(33)
	if from != 0 {
		size += 1 + binary.PutUvarint(tmp[:], uint64(from))
	}
	if payload > 0 {
		size += field(payload)
	}
	if n.framedProposals && kind == "PrePrepare" {
		size = payload
	}
	link, bandwidth := 2*from, n.bps
	touchesStorage := func(pid int) bool { return pid >= storagePID && pid < orderPID }
	if n.storageBPS > 0 && (touchesStorage(from) || touchesStorage(to)) {
		link++
		bandwidth = n.storageBPS
	}
	begin := max(n.now, n.free[link])
	duration := (int64(size)*8_000_000_000 + bandwidth - 1) / bandwidth
	n.free[link] = begin + duration
	arrival := n.free[link] + n.propagation

	if n.resources == nil {
		n.messages = append(n.messages, messageSample{kind, from, to, task, size, n.now, begin, arrival})
	} else {
		if kind == "PrePrepare" {
			n.resources.peakProposalBytes = max(n.resources.peakProposalBytes, size)
		}
		n.resources.bytes += int64(size)
		n.resources.wireWait += begin - n.now
		n.resources.messages++
		if n.resources.byKind != nil {
			v := n.resources.byKind[kind]
			v[0]++
			v[1] += int64(size)
			n.resources.byKind[kind] = v
		}
		n.resources.linkNS[link] += duration
	}
	if n.rxFree == nil {
		n.at(arrival, deliver)
		return
	}
	// Reserve the destination when the first bit arrives. A queued send may
	// otherwise preempt another sender whose first bit arrives earlier.
	rx := 2*to + link%2
	n.at(begin+n.propagation, func() {
		start := max(n.now, n.rxFree[rx])
		if n.resources != nil {
			n.resources.wireWait += start - n.now
			if n.resources.rxNS != nil {
				n.resources.rxNS[rx] += duration
			}
		}
		n.rxFree[rx] = start + duration
		n.at(start+duration, deliver)
	})
}
func (n *simNetwork) work(node int, stage string, raw time.Duration, baseline float64, done func()) {
	base := int64(math.Round(baseline))
	start := n.now
	service := raw.Nanoseconds()
	if n.resources != nil {
		start = max(start, n.resources.cpuFree[node])
	} else if n.cpuFree != nil {
		start = max(start, n.cpuFree[node])
	}
	end := start + service
	if n.resources == nil {
		if n.cpuFree != nil {
			n.cpuFree[node] = end
		}
		n.cpu = append(n.cpu, cpuSample{stage, node, n.now, start, raw.Nanoseconds(), base, end})
	} else {
		n.resources.cpuFree[node] = end
		n.resources.cpuNS[node] += service
		n.resources.cpuWait += start - n.now
	}
	n.at(end, done)
}
