package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"fmt"
	"math/bits"
	"net"
	"net/rpc"
	"sync"
	"time"
)

// NativeConfig is shared by the native PBFT participants and the four worker processes.
type NativeConfig struct {
	Protocol      string
	Span, Windows int
	Workers       []string
	Observer      string
	TwoArchives   bool
	Costs         placementCosts
}
type NativeHeader struct {
	Protocol  string
	Partition int
	Window    int
	Parent    [2]digest
}
type NativeCert struct {
	IDs        []int
	Body       []byte
	Signatures [][]byte
}
type NativeRecord struct {
	Header    NativeHeader
	Stage     string
	Access    []byte `json:",omitempty"`
	Inputs    []byte
	Witness   []NativeCert
	Execution []NativeCert
	Owners    []NativeCert
	Roots     [2]digest
}
type NativeCall struct {
	Inputs []byte
	Header NativeHeader
	Task   int
	Kind   string
	Proofs []byte
	Values []uint64
	Path   []digest
}
type NativeReply struct {
	ID              int
	Body, Signature []byte
}
type nativeWindow struct {
	w     window
	plan  plan
	cfg   NativeConfig
	mode  mode
	graph dependencies
}

func nativeGenesis(c NativeConfig) snapshot {
	return *makeWindowLayout(workload{2 * c.Span, 2 * c.Span}, committees).initial
}
func nativeRoots(s *snapshot) [2]digest { return [2]digest{s.debits.nodes[1], s.credits.nodes[1]} }
func nativeSchedule(c NativeConfig, h NativeHeader, state *snapshot) nativeWindow {
	// Alternate active account banks. Rotate where the recipient keys fall among tasks.
	loc := []int{committees, committees / 2, 0, committees / 2}[(h.Window-1)%4]
	w := window{initial: state, tasks: layoutTasks(workload{2 * c.Span, 2 * c.Span}, loc)}
	bank := (h.Window - 1) % 2 * c.Span
	for t := range w.tasks {
		w.tasks[t] = w.tasks[t][bank : bank+c.Span]
	}
	n := nativeWindow{w: w, cfg: c, mode: batchUpdate, graph: versionGraph(&w)}
	if c.Protocol == "ours" {
		n.mode = adaptivePrefixUpdate
		cfg := deployment{LinkBPS: 1_000_000_000, PropagationNS: 20_000_000}
		var planner adaptivePlanner
		n.plan = planner.planWithScore(&n.w, &c.Costs, true, dependencyScore(&n.graph, &n.w, &c.Costs, cfg))
	}
	m := append([]byte(c.Protocol), byte(h.Partition))
	m = binary.BigEndian.AppendUint64(m, uint64(h.Window))
	m = append(m, scopeMaterial(&n.w, &n.plan)...)
	n.w.scope = packetDigest(digest{}, n.mode, 0, m)
	return n
}

// Decode the ordered application bytes carried by the caller. The fixture is
// the preapproved workload; a proposer cannot replace, omit or reorder a transfer.
func (n *nativeWindow) readInputs(data []byte) error {
	if !bytes.Equal(data, encodeInputs(&n.w)) {
		return fmt.Errorf("ordered inputs differ from the admitted batch")
	}
	for t, b := range n.w.tasks {
		for i := range b {
			n.w.tasks[t][i] = transfer{payer: int(binary.BigEndian.Uint16(data[4:6])), recipient: int(binary.BigEndian.Uint16(data[6:8]))}
			data = data[8:]
		}
	}
	return nil
}
func (n *nativeWindow) ownerBatches() [committees + 1][]ownerEntry {
	var groups [committees + 1][]ownerEntry
	for t, b := range n.w.tasks {
		for i, tx := range b {
			e := ownerEntry{task: t, offset: i, tx: tx}
			groups[t] = append(groups[t], e)
			groups[receiverGroup] = append(groups[receiverGroup], e)
		}
	}
	return groups
}
func wireProof(dst []byte, p opening, height int) []byte {
	dst = binary.BigEndian.AppendUint64(dst, p.value)
	for _, d := range p.siblings[:height] {
		dst = append(dst, d[:]...)
	}
	return dst
}
func unwireProof(b []byte, leaves int) (opening, []byte, error) {
	var p opening
	h := bits.Len(uint(leaves)) - 1
	if len(b) < 8+32*h {
		return p, nil, fmt.Errorf("short opening")
	}
	p.value = binary.BigEndian.Uint64(b)
	b = b[8:]
	for i := 0; i < h; i++ {
		copy(p.siblings[i][:], b[:32])
		b = b[32:]
	}
	return p, b, nil
}

type nativeFollower struct {
	window int
	scope  digest
	state  tree
	reply  NativeReply
}
type NativeWorker struct {
	Cfg       NativeConfig
	Index     int
	keys      simKeys
	mu        sync.Mutex
	followers map[[2]int]*nativeFollower
}

// A worker knows the ordered fixture and commitments. Copies for execution have no account values.
func rootOnly(c NativeConfig, roots [2]digest) snapshot {
	leaves := 32 * c.Span
	s := snapshot{emptyTree(leaves), emptyTree(leaves)}
	s.debits.nodes[1], s.credits.nodes[1] = roots[0], roots[1]
	return s
}
func (a *NativeWorker) Handle(req NativeCall, out *NativeReply) error {
	c, h, g := a.Cfg, req.Header, req.Task
	if h.Protocol != c.Protocol || h.Partition < 0 || h.Partition > 1 || h.Window < 1 || h.Window > c.Windows || g < 0 || g > receiverGroup {
		return fmt.Errorf("wrong worker scope")
	}
	s := rootOnly(c, h.Parent)
	n := nativeSchedule(c, h, &s)
	if err := n.readInputs(req.Inputs); err != nil {
		return err
	}
	pid := g*members + a.Index
	var body []byte
	switch req.Kind {
	case "witness":
		if g >= committees || c.Protocol == "Folium" {
			return fmt.Errorf("unexpected witness")
		}
		input := encodeInputs(&n.w)
		v := packetDigest(n.w.scope, batchUpdate, g, input[g*c.Span*8:(g+1)*c.Span*8])
		*out = NativeReply{pid, v[:], ed25519.Sign(a.keys[pid], v[:])}
		return nil
	case "execute":
		if g >= committees || c.Protocol == "Folium" {
			return fmt.Errorf("unexpected execution")
		}
		var pb proofBundle
		raw := req.Proofs
		for len(raw) > 0 {
			p, rest, err := unwireProof(raw, len(s.debits.values))
			if err != nil {
				return err
			}
			pb.proofs = append(pb.proofs, p)
			raw = rest
		}
		sc := newTaskScratch(len(s.debits.values))
		var err error
		body, err = executeMember(&n.w, &n.graph, g, &n.plan.tasks[g], pb, nil, &sc)
		if err != nil {
			return err
		}
	case "owner":
		if c.Protocol == "ours" {
			return fmt.Errorf("unexpected owner")
		}
		o := ownerRun{distributedWindow: &distributedWindow{w: n.w}, cfg: deployment{Span: c.Span}, folium: c.Protocol == "Folium", batches: n.ownerBatches()}
		t, pos := o.treeFor(g)
		pid = ownerPID(g) + a.Index
		if o.folium {
			if a.Index != g%members {
				return fmt.Errorf("wrong follower")
			}
			a.mu.Lock()
			defer a.mu.Unlock()
			k := [2]int{h.Partition, g}
			f := a.followers[k]
			if f == nil {
				gen := nativeGenesis(c)
				owned := gen.debits.values[g*2*c.Span : min((g+1)*2*c.Span, len(gen.debits.values))]
				if g == receiverGroup {
					owned = gen.credits.values
				}
				f = &nativeFollower{state: treeFromValues(owned)}
				a.followers[k] = f
			}
			if f.window == h.Window && f.scope == n.w.scope {
				*out = f.reply
				return nil
			}
			if f.window+1 != h.Window {
				return fmt.Errorf("wrong follower parent")
			}
			start := 0
			if g != receiverGroup {
				start = g * 2 * c.Span
			}
			copy(t.values[start:], f.state.values)
			// Place this follower's subtree in the global heap at its canonical position.
			for row, size := 1, 1; row < len(f.state.nodes); row, size = row*2, size*2 {
				copy(t.nodes[pos*size:pos*size+size], f.state.nodes[row:row+size])
			}
			at := pos
			for _, d := range req.Path {
				if at <= 1 {
					return fmt.Errorf("excess boundary")
				}
				t.nodes[at^1] = d
				t.nodes[at/2] = parentHash(t.nodes[at&^1], t.nodes[at|1])
				at /= 2
			}
			want := h.Parent[0]
			if g == receiverGroup {
				want = h.Parent[1]
			}
			if at != 1 || t.nodes[1] != want {
				return fmt.Errorf("follower parent commitment mismatch")
			}
			body, _, _ = o.localResult(g, a.Index)
			next := newChanges(len(f.state.values))
			for i, e := range o.batches[g] {
				key := e.tx.payer
				if g == receiverGroup {
					key = e.tx.recipient
				}
				val := binary.BigEndian.Uint64(body[64+i*40+32:])
				f.state.values[key-start] = val
				next.put(key-start, val)
			}
			root, _ := next.rebuild(1, f.state.nodes, f.state.nodes)
			if !bytes.Equal(root[:], body[32:64]) {
				return fmt.Errorf("follower installation mismatch")
			}
			d := packetDigest(n.w.scope, batchUpdate, g, body)
			*out = NativeReply{pid, body, ed25519.Sign(a.keys[pid], d[:])}
			f.window, f.scope, f.reply = h.Window, n.w.scope, *out
			return nil
		}
		if len(req.Values) != len(o.batches[g]) {
			return fmt.Errorf("incomplete owner writes")
		}
		raw := req.Proofs
		view := make(hashes, len(t.nodes))
		want := h.Parent[0]
		if g == receiverGroup {
			want = h.Parent[1]
		}
		for i, e := range o.batches[g] {
			p, rest, err := unwireProof(raw, len(t.values))
			if err != nil {
				return err
			}
			raw = rest
			key := e.tx.payer
			if g == receiverGroup {
				key = e.tx.recipient
			}
			if !p.verify(key, len(t.values), want, view) {
				return fmt.Errorf("invalid owner opening")
			}
			o.batches[g][i].value = req.Values[i]
		}
		if len(raw) > 0 {
			return fmt.Errorf("trailing owner proof")
		}
		o.ownerViews[g][a.Index] = view
		body, _, _ = o.localResult(g, a.Index)
	default:
		return fmt.Errorf("unknown RPC")
	}
	d := packetDigest(n.w.scope, n.mode, g, body)
	*out = NativeReply{pid, body, ed25519.Sign(a.keys[pid], d[:])}
	return nil
}
func nativeRPC(addr, method string, req, resp any) error {
	wire, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		return err
	}
	defer wire.Close()
	if err := wire.SetDeadline(time.Now().Add(20 * time.Second)); err != nil {
		return err
	}
	conn := rpc.NewClient(wire)
	defer conn.Close()
	return conn.Call(method, req, resp)
}
