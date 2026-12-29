package main

import (
	"bytes"
	"fmt"
	"sort"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/rlp"
)

type foliumRangePlan struct {
	Cuts           []int
	Training       string
	TrainingOffset int
	CrossTransfers int
	byAccount      []int
}

// Preserve the original nibble boundaries when a whole nibble belongs to
// one follower. At 32 followers each half of a nibble covers eight prefixes.
func fixedFoliumOwner(prefix byte, followers int) int {
	if followers <= 16 {
		return foliumRange(int(prefix>>4), followers)
	}
	return int(prefix) * followers / 256
}

func fixedFoliumRanges(in *loadInput, followers int) *foliumRangePlan {
	p := &foliumRangePlan{}
	for g := 1; g < followers; g++ {
		p.Cuts = append(p.Cuts, (g*256+followers-1)/followers)
	}
	p.assign(in)
	return p
}

func learnFoliumRanges(history, current *loadInput, followers, offset int) *foliumRangePlan {
	var hist [256]int
	prefix := make([]byte, len(history.addresses))
	for i, name := range history.addresses {
		prefix[i] = historicalKeyBytes(name)[0]
	}
	for _, t := range history.tx {
		hist[prefix[t.from]]++
		hist[prefix[t.to]]++
	}
	p := &foliumRangePlan{Training: foliumInputID(history), TrainingOffset: offset, Cuts: minimaxCuts(hist, followers)}
	p.assign(current)
	return p
}

// Minimize the busiest follower's write count using only the training
// histogram. dp[k][b] covers the first b byte prefixes with k ranges.
// Break ties toward a balanced last range, even with a dominant hot key.
func minimaxCuts(hist [256]int, followers int) []int {
	var prefix [257]int
	for i, v := range hist {
		prefix[i+1] = prefix[i] + v
	}
	back := make([][257]int, followers+1)
	prev := prefix
	for k := 2; k <= followers; k++ {
		var next [257]int
		for b := k; b <= len(hist); b++ {
			best, imbalance := prefix[b]+1, 0
			for split := k - 1; split < b; split++ {
				last := prefix[b] - prefix[split]
				peak := max(prev[split], last)
				delta := last*k - prefix[b]
				gap := max(delta, -delta)
				if peak < best || peak == best && gap < imbalance {
					best, imbalance, back[k][b] = peak, gap, split
				}
			}
			next[b] = best
		}
		prev = next
	}
	cuts := make([]int, followers-1)
	b := len(hist)
	for k := followers; k > 1; k-- {
		b = back[k][b]
		cuts[k-2] = b
	}
	return cuts
}

func (p *foliumRangePlan) assign(current *loadInput) {
	p.byAccount = make([]int, len(current.addresses))
	p.CrossTransfers = 0
	for i, name := range current.addresses {
		p.byAccount[i] = p.owner(int(historicalKeyBytes(name)[0]))
	}
	for _, tx := range current.tx {
		if p.byAccount[tx.from] != p.byAccount[tx.to] {
			p.CrossTransfers++
		}
	}
}
func historicalKeyBytes(name string) []byte   { return crypto.Keccak256(foliumAddress(name)) }
func (p *foliumRangePlan) owner(b int) int    { return sort.SearchInts(p.Cuts, b+1) }
func (p *foliumRangePlan) shared(hi int) bool { return p.owner(16*hi) != p.owner(16*hi+15) }

func emptyBranch() []rlp.RawValue {
	v := make([]rlp.RawValue, 17)
	for i := range v {
		v[i] = rlp.RawValue{0x80}
	}
	return v
}
func foliumChildren(blob []byte, virtual map[common.Hash][]byte) ([]rlp.RawValue, error) {
	if bytes.Equal(blob, []byte{0x80}) {
		return emptyBranch(), nil
	}
	var node []rlp.RawValue
	if err := rlp.DecodeBytes(blob, &node); err != nil {
		return nil, err
	}
	switch len(node) {
	case 2:
		i, v, err := shortFoliumChild(node, virtual)
		if err != nil {
			return nil, err
		}
		out := emptyBranch()
		out[i] = v
		return out, nil
	case 17:
		if !bytes.Equal(node[16], []byte{0x80}) {
			return nil, fmt.Errorf("nonempty prefix value")
		}
		return node, nil
	default:
		return nil, fmt.Errorf("invalid authenticated prefix")
	}
}
func foliumRef(blob []byte) rlp.RawValue {
	if len(blob) < 32 {
		return blob
	}
	b, _ := rlp.EncodeToBytes(crypto.Keccak256(blob))
	return b
}
func resolveFoliumRef(ref rlp.RawValue, virtual map[common.Hash][]byte, get func(common.Hash) ([]byte, error)) ([]byte, error) {
	if len(ref) > 0 && ref[0] >= 0xc0 {
		return ref, nil
	}
	var h []byte
	if err := rlp.DecodeBytes(ref, &h); err != nil || len(h) != 32 {
		return nil, fmt.Errorf("invalid prefix reference")
	}
	id := common.BytesToHash(h)
	v := virtual[id]
	if v == nil {
		var err error
		v, err = get(id)
		if err != nil {
			return nil, err
		}
	}
	if crypto.Keccak256Hash(v) != id {
		return nil, fmt.Errorf("unauthenticated prefix child")
	}
	return v, nil
}

// A partition boundary inside a nibble requires its branch node in the proof.
// Unsplit prefixes retain their original reference. Unchanged owners reuse their
// previous authenticated frontier at the proposer.
func (p *foliumRangePlan) frontier(root []byte, get func(common.Hash) ([]byte, error), put func([]byte, []byte) error) error {
	virtual := map[common.Hash][]byte{}
	children, err := foliumChildren(root, virtual)
	if err != nil {
		return err
	}
	for hi, ref := range children[:16] {
		if !p.shared(hi) || len(ref) != 33 || ref[0] != 0xa0 {
			continue
		}
		id := common.BytesToHash(ref[1:])
		if virtual[id] != nil {
			continue
		}
		blob, err := resolveFoliumRef(ref, virtual, get)
		if err != nil {
			return err
		}
		if err = put(id[:], blob); err != nil {
			return err
		}
	}
	return nil
}

func (p *foliumRangePlan) merge(roots []common.Hash, blobs [][]byte, proofs []map[common.Hash][]byte) (common.Hash, error) {
	top := emptyBranch()
	var sub [16][]rlp.RawValue
	var contributors [16]int
	live := 0
	var single common.Hash
	for g, blob := range blobs {
		if crypto.Keccak256Hash(blob) != roots[g] {
			return common.Hash{}, fmt.Errorf("invalid participant root")
		}
		if bytes.Equal(blob, []byte{0x80}) {
			continue
		}
		live++
		single = roots[g]
		virtual := map[common.Hash][]byte{}
		kids, err := foliumChildren(blob, virtual)
		if err != nil {
			return common.Hash{}, err
		}
		for hi, ref := range kids[:16] {
			if bytes.Equal(ref, []byte{0x80}) {
				continue
			}
			contributors[hi]++
			top[hi] = ref
			if !p.shared(hi) {
				if p.owner(16*hi) != g {
					return common.Hash{}, fmt.Errorf("unowned trie branch")
				}
				continue
			}
			child, err := resolveFoliumRef(ref, virtual, func(h common.Hash) ([]byte, error) { return proofs[g][h], nil })
			if err != nil {
				return common.Hash{}, err
			}
			grand, err := foliumChildren(child, nil)
			if err != nil {
				return common.Hash{}, err
			}
			if sub[hi] == nil {
				sub[hi] = emptyBranch()
			}
			for lo, r := range grand[:16] {
				if bytes.Equal(r, []byte{0x80}) {
					continue
				}
				if p.owner(16*hi+lo) != g || !bytes.Equal(sub[hi][lo], []byte{0x80}) {
					return common.Hash{}, fmt.Errorf("overlapping or unowned byte prefix")
				}
				sub[hi][lo] = r
			}
		}
	}
	if live == 0 {
		return crypto.Keccak256Hash([]byte{0x80}), nil
	}
	if live == 1 {
		return single, nil
	}
	count, only := 0, 0
	for hi, n := range contributors {
		if n == 0 {
			continue
		}
		count++
		only = hi
		if n > 1 {
			// Different owners here occupy disjoint second nibbles, so this node is a branch.
			raw, err := rlp.EncodeToBytes(sub[hi])
			if err != nil {
				return common.Hash{}, err
			}
			top[hi] = foliumRef(raw)
		}
	}
	if count == 1 {
		path, _ := rlp.EncodeToBytes([]byte{0x10 | byte(only)})
		top = []rlp.RawValue{path, top[only]}
	}
	raw, err := rlp.EncodeToBytes(top)
	return crypto.Keccak256Hash(raw), err
}
