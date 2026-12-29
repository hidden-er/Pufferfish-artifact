package main

import (
	"bytes"
	"encoding/binary"
	"encoding/csv"
	"fmt"
	"io"
	"math/big"
	"math/bits"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/ethereum/go-ethereum/crypto"
)

type loadTx struct {
	from, to, bytes int
	amount          *big.Int
	nonce           uint64
}
type loadInput struct {
	rangePlan      *foliumRangePlan
	scope          digest
	wire           *loadWireCodec
	foliumPrefixes []byte
	tx             []loadTx
	owners         []int
	opening        []loadAccount
	expected       digest
	addresses      []string
	sourceRows     []int
}
type loadAccount struct {
	balance *big.Int
	nonce   uint64
}
type loadLedger struct {
	accounts []loadAccount
	nodes    hashes
	leaves   int
}

func loadLeaf(index int, a loadAccount) digest {
	b := binary.BigEndian.AppendUint32([]byte{0}, uint32(index))
	b = binary.BigEndian.AppendUint64(b, a.nonce)
	return keccak256(append(b, a.balance.Bytes()...))
}
func newLoadLedger(accounts []loadAccount) *loadLedger {
	leaves := 1
	for leaves < len(accounts) {
		leaves *= 2
	}
	v := &loadLedger{slices.Clone(accounts), make(hashes, 2*leaves), leaves}
	for i, a := range accounts {
		v.nodes[leaves+i] = loadLeaf(i, a)
	}
	for i := leaves - 1; i > 0; i-- {
		v.nodes[i] = parentHash(v.nodes[i*2], v.nodes[i*2+1])
	}
	return v
}

// Balances are immutable values; changes replace pointers and never mutate parents.
func (v *loadLedger) install(changes map[int]loadAccount) digest {
	indices := make([]int, 0, len(changes))
	for i, a := range changes {
		v.accounts[i] = a
		v.nodes[v.leaves+i] = loadLeaf(i, a)
		indices = append(indices, v.leaves+i)
	}
	slices.Sort(indices)
	for len(indices) > 0 && indices[0] > 1 {
		n := 0
		for _, p := range indices {
			j := p / 2
			if n > 0 && indices[n-1] == j {
				continue
			}
			indices[n] = j
			n++
			v.nodes[j] = parentHash(v.nodes[j*2], v.nodes[j*2+1])
		}
		indices = indices[:n]
	}
	return v.nodes[1]
}
func loadDebit(a loadAccount, value *big.Int) loadAccount {
	if a.balance.Cmp(value) < 0 {
		panic("unfunded load transaction")
	}
	return loadAccount{new(big.Int).Sub(a.balance, value), a.nonce + 1}
}
func loadCredit(a loadAccount, value *big.Int) loadAccount {
	return loadAccount{new(big.Int).Add(a.balance, value), a.nonce}
}
func applyLoadInput(state []loadAccount, t loadTx) {
	state[t.from] = loadDebit(state[t.from], t.amount)
	state[t.to] = loadCredit(state[t.to], t.amount)
}

type loadPair struct {
	from, to                               string
	amount                                 *big.Int
	senderOwner, recipientOwner, sourceRow int
}

func (in *loadInput) cross(id int) bool {
	t := in.tx[id]
	return in.owners[t.from] != in.owners[t.to]
}

// Keep every eligible transfer in the interval, including both routes, and
// report the observed cross-shard count. A nil CrossPercent is the old
// cross-only path and also disables mixed-route protocol handling.
const observedCrossPercent = -1

func (c loadConfig) validCrossMix() bool {
	if c.CrossPercent == nil {
		return true
	}
	ratio := *c.CrossPercent
	if ratio == observedCrossPercent {
		return c.Pattern == "history" && c.HistorySpan == c.Total
	}
	return ratio >= 0 && ratio <= 100 && c.HistorySpan >= c.Total && c.Total*ratio%100 == 0
}

// Adjacent pairs have opposite sender homes. Reverse the low five bits so
// that the same addresses are balanced at 4, 8, 16 and 32 partitions.
// Both pairs either stay local or switch halves; rotating the selection
// across cycles keeps the ratio independent of the sender's partition.
func syntheticPrefix(pair, side, ratio int, hot bool) byte {
	target := bits.Reverse8(byte(pair)) & 0xf8
	if hot {
		target &= 0x80
	}
	rank := (pair/2 + pair/32) % 4
	if side == 1 && rank*25 < ratio {
		target ^= 0x80
	}
	return target
}

func readLoadInput(path string, cfg loadConfig) (*loadInput, error) {
	if !cfg.validCrossMix() {
		return nil, fmt.Errorf("invalid cross-shard selection for %s", cfg.Pattern)
	}
	// For controlled layouts, change only the destinations of the same
	// ordered account pairs. Older oversampled runs select historical rows.
	paired := (cfg.Pattern == "spread-prefix" || cfg.Pattern == "two-prefix") && cfg.CrossPercent != nil && cfg.HistorySpan == cfg.Total
	if paired && (*cfg.CrossPercent%25 != 0 || cfg.AccountPairs <= 0 || cfg.AccountPairs%8 != 0 || cfg.Total%8 != 0) {
		return nil, fmt.Errorf("paired layouts require 25-point ratios and multiples of eight pairs and transfers")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	reader := csv.NewReader(f)
	var pairs []loadPair
	eligible := 0
	limit := cfg.Total
	if cfg.CrossPercent != nil {
		limit = cfg.HistorySpan
	}
	prefixes := map[string]int{}
	prefix := func(name string) int {
		if g, ok := prefixes[name]; ok {
			return g
		}
		g := fixedFoliumOwner(historicalKeyBytes(name)[0], committees)
		prefixes[name] = g
		return g
	}
	for row := 0; len(pairs) < limit; row++ {
		r, err := reader.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if len(r) < 9 || r[6] != "0" || r[7] != "0" || len(r[3]) != 42 || len(r[4]) != 42 {
			continue
		}
		a, b := strings.ToLower(r[3]), strings.ToLower(r[4])
		from, err1 := strconv.ParseUint(a[34:], 16, 32)
		to, err2 := strconv.ParseUint(b[34:], 16, 32)
		if err1 != nil || err2 != nil {
			return nil, fmt.Errorf("invalid account in row %d", row)
		}
		g, h := int(from%committees), int(to%committees)
		if cfg.SharedRanges && !paired {
			g, h = prefix(a), prefix(b)
		}
		if cfg.CrossPercent == nil && g == h {
			continue
		}
		if eligible < cfg.Offset {
			eligible++
			continue
		}
		v, ok := new(big.Int).SetString(r[8], 10)
		if !ok || v.Sign() < 0 {
			return nil, fmt.Errorf("invalid value in row %d", row)
		}
		pairs = append(pairs, loadPair{a, b, v, g, h, row})
	}
	if len(pairs) != limit {
		return nil, fmt.Errorf("only %d of %d requested eligible transfers", len(pairs), limit)
	}
	if cfg.CrossPercent != nil && !paired && *cfg.CrossPercent != observedCrossPercent {
		var err error
		pairs, err = stratifyLoad(pairs, cfg.Total, *cfg.CrossPercent)
		if err != nil {
			return nil, err
		}
	}
	mapping := map[string]int{}
	// Keep transfer IDs, amounts, nonces, conflict graph and sorted ledger
	// positions identical in the paired layouts. Only hash-prefix ownership changes.
	remap := map[[2]int]string{}
	address := func(side, i int) string {
		key := [2]int{side, i}
		if a, ok := remap[key]; ok {
			return a
		}
		wanted, mask := byte(i%8+8*side)<<4, byte(0xf0)
		if paired {
			wanted = syntheticPrefix(i, side, *cfg.CrossPercent, cfg.Pattern == "two-prefix")
			mask = 0xf8
		} else if cfg.Pattern == "two-prefix" {
			wanted = byte(side) << 7
		}
		var raw [20]byte
		raw[0] = byte(side + 1)
		binary.BigEndian.PutUint64(raw[4:12], uint64(i))
		for salt := uint64(0); ; salt++ {
			binary.BigEndian.PutUint64(raw[12:], salt)
			if crypto.Keccak256(raw[:])[0]&mask == wanted {
				break
			}
		}
		a := fmt.Sprintf("0x%x", raw)
		remap[key] = a
		return a
	}
	for i := range pairs {
		p := &pairs[i]
		switch cfg.Pattern {
		case "history":
		case "spread-prefix", "two-prefix":
			if cfg.AccountPairs < 1 {
				return nil, fmt.Errorf("prefix fixture needs an account-pair count")
			}
			k := i % cfg.AccountPairs
			p.from, p.to = address(0, k), address(1, k)
			p.senderOwner, p.recipientOwner = prefix(p.from), prefix(p.to)
		case "rotating":
			p.from = fmt.Sprintf("%02d/s/%05d", p.senderOwner, i%(8*cfg.Batch))
			p.to = fmt.Sprintf("%02d/r/%05d", p.recipientOwner, i%(8*cfg.Batch))
		case "hot":
			p.to = fmt.Sprintf("%02d/hot", p.recipientOwner)
		default:
			return nil, fmt.Errorf("unknown pattern %q", cfg.Pattern)
		}
		mapping[p.from], mapping[p.to] = p.senderOwner, p.recipientOwner
	}
	var names []string
	for k := range mapping {
		names = append(names, k)
	}
	slices.Sort(names)
	if cfg.LedgerHashOrder {
		hashes := make(map[string][]byte, len(names))
		for _, a := range names {
			hashes[a] = crypto.Keccak256(foliumAddress(a))
		}
		slices.SortStableFunc(names, func(a, b string) int { return bytes.Compare(hashes[a], hashes[b]) })
	}
	indices := map[string]int{}
	input := &loadInput{addresses: names}
	for i, name := range names {
		indices[name] = i
		input.owners = append(input.owners, mapping[name])
		input.opening = append(input.opening, loadAccount{big.NewInt(1), 0})
	}
	nextNonce := make([]uint64, len(names))
	for _, p := range pairs {
		i, j := indices[p.from], indices[p.to]
		input.opening[i].balance.Add(input.opening[i].balance, p.amount)
		input.tx = append(input.tx, loadTx{i, j, 54 + len(p.amount.Bytes()), p.amount, nextNonce[i]})
		nextNonce[i]++
		if cfg.CrossPercent != nil {
			input.sourceRows = append(input.sourceRows, p.sourceRow)
		}
	}
	ref := slices.Clone(input.opening)
	cross := 0
	for i, tx := range input.tx {
		cross += boolInt(input.cross(i))
		applyLoadInput(ref, tx)
	}
	if paired && cross*100 != cfg.Total*(*cfg.CrossPercent) {
		return nil, fmt.Errorf("paired layout produced %d cross-shard transfers for %d%% of %d", cross, *cfg.CrossPercent, cfg.Total)
	}
	input.expected = newLoadLedger(ref).nodes[1]
	return input, nil
}

// Select evenly spaced real rows within each ownership stratum of the same
// historical interval, then preserve their original interleaved order.
func stratifyLoad(rows []loadPair, total, percent int) ([]loadPair, error) {
	want := [2]int{total - total*percent/100, total * percent / 100}
	var have, seen, used [2]int
	for _, r := range rows {
		have[boolInt(r.senderOwner != r.recipientOwner)]++
	}
	for k, n := range want {
		if n > have[k] {
			return nil, fmt.Errorf("stratum %d needs %d records, found %d", k, n, have[k])
		}
	}
	selected := make([]loadPair, 0, total)
	for _, r := range rows {
		k := boolInt(r.senderOwner != r.recipientOwner)
		if used[k] < want[k] && seen[k] == (2*used[k]+1)*have[k]/(2*want[k]) {
			selected = append(selected, r)
			used[k]++
		}
		seen[k]++
	}
	if len(selected) != total {
		return nil, fmt.Errorf("stratification selected %d rows", len(selected))
	}
	return selected, nil
}
