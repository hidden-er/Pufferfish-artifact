package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/rpc"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

type NativeAck struct {
	RelayDomain             bool `json:",omitempty"`
	Partition, Node, Window int
	Height                  uint64
	Kind                    string
	NativeDigest, ContentID []byte
	Signature               []byte
}

func (a NativeAck) message() []byte {
	v := append([]byte("application-publication-v1/"), a.Kind...)
	v = append(v, byte(a.Partition), byte(a.Node))
	v = binary.BigEndian.AppendUint64(v, a.Height)
	v = binary.BigEndian.AppendUint32(v, uint32(a.Window))
	v = append(v, a.NativeDigest...)
	return append(v, a.ContentID...)
}
func (a NativeAck) key() int {
	if a.Kind == "durable" {
		return storagePID + a.Node
	}
	return orderPID + a.Node
}
func (a NativeAck) signingKey(keys *simKeys) ed25519.PrivateKey {
	key := keys[a.key()]
	if !a.RelayDomain {
		return key
	}
	seed := keccak256(append([]byte(fmt.Sprintf("Folium/relay/%d/", a.Partition)), key.Seed()...))
	return ed25519.NewKeyFromSeed(seed[:])
}
func (a NativeAck) valid(keys *simKeys) bool {
	return (a.Partition >= 0 && (a.Partition < 2 || a.RelayDomain && a.Partition < committees)) && a.Height > 0 && a.Window > 0 && a.Node >= 0 && a.Node < orderReplicas && (a.Kind == "commit" || a.Kind == "durable" && a.Node < storeReplicas) && len(a.NativeDigest) == 32 && len(a.ContentID) == 32 && ed25519.Verify(a.signingKey(keys).Public().(ed25519.PublicKey), a.message(), a.Signature)
}

type nativeReceiptSet struct {
	content, native string
	commit, durable map[int]bool
	published       bool
}
type NativeObserver struct {
	mu     sync.Mutex
	file   *os.File
	keys   simKeys
	groups map[[2]int]*nativeReceiptSet
}

func (o *NativeObserver) Observe(a NativeAck, ok *bool) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if !a.valid(&o.keys) {
		return fmt.Errorf("invalid receipt")
	}
	k := [2]int{a.Partition, a.Window}
	m := o.groups[k]
	if m == nil {
		m = &nativeReceiptSet{string(a.ContentID), string(a.NativeDigest), map[int]bool{}, map[int]bool{}, false}
		o.groups[k] = m
	}
	if m.content != string(a.ContentID) || m.native != string(a.NativeDigest) {
		return fmt.Errorf("conflicting publication records")
	}
	seen := m.commit
	if a.Kind == "durable" {
		seen = m.durable
	}
	if !seen[a.Node] {
		seen[a.Node] = true
		publish := !m.published && len(m.commit) >= orderQuorum && len(m.durable) >= 2
		r := struct {
			Ack        NativeAck
			ReceivedNS int64
			Published  bool
		}{a, time.Now().UnixNano(), publish}
		if err := json.NewEncoder(o.file).Encode(r); err != nil {
			return err
		}
		if publish {
			// The per-partition archives are already durable. A shared measurement
			// log must not serialize independent consensus groups on another fsync.
			if !a.RelayDomain {
				if err := o.file.Sync(); err != nil {
					return err
				}
			}
			m.published = true
		}
	}
	*ok = true
	return nil
}

type NativeNode struct {
	mu   sync.Mutex
	app  *NativeApplication
	node int
	dir  string
}

func ReadNativeConfig(path string) (NativeConfig, error) {
	var c NativeConfig
	b, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}
	err = json.Unmarshal(b, &c)
	return c, err
}
func OpenNativeNode(part, node uint64) (*NativeNode, error) {
	c, err := ReadNativeConfig("native.json")
	if err != nil {
		return nil, err
	}
	a, err := NewNativeApplication(c, int(part))
	if err != nil {
		return nil, err
	}
	if node >= orderReplicas {
		return nil, fmt.Errorf("invalid ordering member")
	}
	n := &NativeNode{app: a, node: int(node), dir: filepath.Join("archive", fmt.Sprintf("p%d-n%d", part, node))}
	if n.archives() {
		if err := os.MkdirAll(n.dir, 0700); err != nil {
			return nil, err
		}
	}
	return n, nil
}
func (n *NativeNode) archives() bool {
	return n.node < storeReplicas && !(n.app.Cfg.TwoArchives && n.node == storeReplicas-1)
}
func (n *NativeNode) Propose(h uint64) ([]byte, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.app.Propose(h)
}
func (n *NativeNode) Check(h uint64, data []byte) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	_, err := n.app.Apply(h, data, false)
	return err
}

type NativeEntry struct {
	Height uint64
	Data   []byte
	Commit NativeAck
}

func nativeWrite(dir string, h uint64, entry NativeEntry) error {
	// Rename only after the complete record is on disk, then sync the directory before acknowledging.
	path := filepath.Join(dir, fmt.Sprintf("%06d.json", h))
	f, err := os.CreateTemp(dir, ".slot-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = json.NewEncoder(f).Encode(entry); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err = os.Rename(f.Name(), path); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
func (n *NativeNode) Commit(h uint64, data, requestDigest []byte) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	r, err := n.app.Apply(h, data, true)
	if err != nil || r == nil {
		return err
	}
	id := nativeContentID(data)
	ack := NativeAck{Partition: n.app.Part, Node: n.node, Window: r.Header.Window, Height: h, Kind: "commit", NativeDigest: requestDigest, ContentID: id[:]}
	ack.Signature = ed25519.Sign(n.app.keys[ack.key()], ack.message())
	send := func(a NativeAck) error { var ok bool; return nativeRPC(n.app.Cfg.Observer, "Observer.Observe", a, &ok) }
	if r.Stage == "T" {
		if err = send(ack); err != nil {
			return err
		}
	}
	if n.archives() {
		if err = nativeWrite(n.dir, h, NativeEntry{h, data, ack}); err != nil {
			return err
		}
		if r.Stage == "T" {
			ack.Kind = "durable"
			ack.Signature = ed25519.Sign(n.app.keys[ack.key()], ack.message())
			return send(ack)
		}
	}
	return nil
}
func nativeReplay(config, dir string, part, node int) (map[string]any, error) {
	c, err := ReadNativeConfig(config)
	if err != nil {
		return nil, err
	}
	a, err := NewNativeApplication(c, part)
	if err != nil {
		return nil, err
	}
	paths, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil {
		return nil, err
	}
	sort.Strings(paths)
	var roots [][2]string
	sha := sha256.New()
	slots := map[string]int{}
	workerSigs := map[string]int{}
	var last uint64
	for i, path := range paths {
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		var e NativeEntry
		if err = json.Unmarshal(raw, &e); err != nil {
			return nil, err
		}
		id := nativeContentID(e.Data)
		if e.Height != uint64(i+1) || !e.Commit.valid(&a.keys) || e.Commit.Node != node || e.Commit.Partition != part || e.Commit.Kind != "commit" || e.Commit.Height != e.Height || !bytes.Equal(e.Commit.ContentID, id[:]) {
			return nil, fmt.Errorf("invalid journal entry %d", i)
		}
		r, err := a.Apply(e.Height, e.Data, true)
		if err != nil {
			return nil, err
		}
		if r == nil || r.Header.Window != e.Commit.Window {
			return nil, fmt.Errorf("wrong recovered window")
		}
		slots[r.Stage]++
		last = e.Height
		for typ, cs := range map[string][]NativeCert{"witness": r.Witness, "executor": r.Execution, "owner": r.Owners} {
			for _, cert := range cs {
				workerSigs[typ] += len(cert.IDs)
			}
		}
		if r.Stage == "T" {
			roots = append(roots, [2]string{hex.EncodeToString(r.Roots[0][:]), hex.EncodeToString(r.Roots[1][:])})
			sha.Write(r.Inputs)
		}
	}
	_, next := a.slot(last + 1)
	if next != "" || len(roots) != c.Windows {
		return nil, fmt.Errorf("incomplete recovery %d/%d windows", len(roots), c.Windows)
	}
	return map[string]any{"slots": slots, "windows": len(roots), "transactions": len(roots) * c.Span * committees, "input_stream_sha256": hex.EncodeToString(sha.Sum(nil)), "roots": roots, "signatures": workerSigs}, nil
}
func nativeFlags(logPath, addr, config, dir *string, index, part *int) *flag.FlagSet {
	fs := flag.NewFlagSet("native application", flag.ContinueOnError)
	fs.StringVar(config, "config", "native.json", "native application configuration")
	fs.StringVar(addr, "addr", "", "local RPC address")
	fs.StringVar(logPath, "log", "", "observer event log")
	fs.StringVar(dir, "dir", "", "durable record directory")
	fs.IntVar(index, "node", 0, "physical member index")
	fs.IntVar(part, "partition", 0, "native partition")
	return fs
}
func nativeTool(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("native application role required")
	}
	var cfg, addr, config, dir string
	var index, part int
	fs := nativeFlags(&cfg, &addr, &config, &dir, &index, &part)
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if args[0] == "verify-receipts" {
		d := json.NewDecoder(os.Stdin)
		keys := makeSimKeys()
		count := 0
		for {
			var record struct{ Ack NativeAck }
			err := d.Decode(&record)
			if err == io.EOF {
				break
			}
			if err != nil {
				return err
			}
			if !record.Ack.valid(&keys) {
				return fmt.Errorf("invalid receipt at position %d", count+1)
			}
			count++
		}
		if count == 0 {
			return fmt.Errorf("empty receipt stream")
		}
		return json.NewEncoder(os.Stdout).Encode(count)
	}
	if args[0] == "recover" {
		r, err := nativeReplay(config, dir, part, index)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(r)
	}
	c, err := ReadNativeConfig(config)
	if err != nil {
		return err
	}
	server := rpc.NewServer()
	switch args[0] {
	case "worker":
		if index < 0 || index >= members {
			return fmt.Errorf("bad worker index")
		}
		err = server.RegisterName("Worker", &NativeWorker{Cfg: c, Index: index, keys: makeSimKeys(), followers: map[[2]int]*nativeFollower{}})
	case "observer":
		f, e := os.OpenFile(cfg, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			return e
		}
		defer f.Close()
		err = server.RegisterName("Observer", &NativeObserver{file: f, keys: makeSimKeys(), groups: map[[2]int]*nativeReceiptSet{}})
	default:
		return fmt.Errorf("unknown native role %q", args[0])
	}
	if err != nil {
		return err
	}
	l, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	defer l.Close()
	server.Accept(l)
	return nil
}
