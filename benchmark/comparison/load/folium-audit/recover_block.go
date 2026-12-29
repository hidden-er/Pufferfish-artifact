//go:build ignore

// Build within the pinned v1 module. Decode original block bytes and recover
// every published native root independently from the initial endowments and transfers.
package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"encoding/csv"
	"encoding/gob"
	"encoding/hex"
	"encoding/json"
	"io"
	"math/big"
	"os"
	"strconv"
	"strings"

	"blockEmulator/chain"
	"blockEmulator/core"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/trie"
)

type foliumAccount struct {
	AcAddress             string
	Nonce                 uint64
	Balance               *big.Int
	StorageRoot, CodeHash []byte
}
type stored struct {
	Height uint64
	Data   []byte
	Commit struct{ ContentID []byte }
}
type transfer struct {
	From, To     string
	Value        []byte
	Index, Nonce uint64
	Relayed      bool
}
type body struct {
	Root, Block []byte
	Txs         []transfer
}

func need(e error) {
	if e != nil {
		panic(e)
	}
}
func main() {
	// Gob assigns wire type numbers on first encode. Bootstrap accounts in the
	// same order as a fresh follower so replay reconstructs its exact MPT bytes.
	var prime bytes.Buffer
	need(gob.NewEncoder(&prime).Encode(foliumAccount{Balance: big.NewInt(1)}))
	f, e := os.Open(os.Args[1])
	need(e)
	defer f.Close()
	z, e := gzip.NewReader(f)
	need(e)
	defer z.Close()
	n, e := strconv.Atoi(os.Args[2])
	need(e)
	states := map[string]*foliumAccount{}
	seen := map[uint64]bool{}
	strictNonce := len(os.Args) == 7 && os.Args[6] == "--sender-nonce"
	multi := len(os.Args) == 6 || strictNonce
	parts, part := 1, 0
	var original [][]string
	if multi {
		parts, e = strconv.Atoi(os.Args[3])
		need(e)
		part, e = strconv.Atoi(os.Args[4])
		need(e)
		input, err := os.Open(os.Args[5])
		need(err)
		defer input.Close()
		rd := csv.NewReader(input)
		for {
			row, err := rd.Read()
			if err == io.EOF {
				break
			}
			need(err)
			a, b := strings.ToLower(row[3][2:]), strings.ToLower(row[4][2:])
			original = append(original, []string{a, b, row[8]})
			for _, k := range []string{a, b} {
				if states[k] == nil {
					states[k] = &foliumAccount{Balance: big.NewInt(1)}
				}
			}
			v, ok := new(big.Int).SetString(row[8], 10)
			if !ok {
				panic("invalid integer")
			}
			states[a].Balance.Add(states[a].Balance, v)
		}
	}
	belongs := func(k string) bool {
		v, err := strconv.ParseUint(k[len(k)-8:], 16, 32)
		need(err)
		return int(v%uint64(parts)) == part
	}
	trees := make([]*trie.Trie, n)
	for g := range trees {
		trees[g] = trie.NewEmpty(trie.NewDatabase(rawdb.NewMemoryDatabase()))
	}
	put := func(k string) {
		raw, e := hex.DecodeString(k)
		need(e)
		g := int(binary.BigEndian.Uint32(raw[len(raw)-4:])%10) * n / 10
		if multi {
			if !belongs(k) {
				return
			}
			// Independent oracle directly builds one MPT for the whole partition.
			g = 0
		}
		var buf bytes.Buffer
		need(gob.NewEncoder(&buf).Encode(states[k]))
		need(trees[g].Update(crypto.Keccak256(raw), buf.Bytes()))
	}
	type stamp struct {
		Height       uint64
		StartNS      int64
		EncodedBytes int
	}
	stamps := []stamp{}
	var blocks []*core.Block
	scan := bufio.NewScanner(z)
	scan.Buffer(make([]byte, 65536), 64<<20)
	var previous *core.Block
	for scan.Scan() {
		var entry stored
		need(json.Unmarshal(scan.Bytes(), &entry))
		var v body
		need(json.Unmarshal(entry.Data, &v))
		b := core.DecodeB(v.Block)
		id := crypto.Keccak256Hash(v.Block)
		if !bytes.Equal(id[:], entry.Commit.ContentID) || b.Header.Number != entry.Height || !bytes.Equal(b.Header.TxRoot, chain.GetTxTreeRoot(b.Body)) || !bytes.Equal(b.Header.StateRoot, v.Root) || len(b.Body) != len(v.Txs) {
			panic("invalid v1 block")
		}
		if previous != nil && previous.Header.Number+1 == entry.Height && !bytes.Equal(b.Header.ParentBlockHash, previous.Hash) {
			panic("wrong parent block")
		}
		previous = b
		for i, t := range b.Body {
			x := v.Txs[i]
			index := t.Nonce
			if strictNonce {
				index = uint64(t.Time.UnixNano() - 1)
				if x.Nonce != t.Nonce {
					panic("archived account nonce mismatch")
				}
			}
			if !multi && index != uint64(len(seen)) || t.Relayed != x.Relayed || x.Index != index || seen[index] || x.From != t.Sender || x.To != t.Recipient || t.Value.Cmp(new(big.Int).SetBytes(x.Value)) != 0 {
				panic("transaction identity mismatch")
			}
			seen[index] = true
			if multi {
				row := original[index]
				if t.Sender != row[0] || t.Recipient != row[1] || t.Value.String() != row[2] || t.Relayed == belongs(t.Sender) || t.Relayed && !belongs(t.Recipient) {
					panic("wrong partition or historical input")
				}
				continue
			}
			for _, k := range []string{t.Sender, t.Recipient} {
				if states[k] == nil {
					states[k] = &foliumAccount{Balance: big.NewInt(1)}
				}
			}
			states[t.Sender].Balance.Add(states[t.Sender].Balance, t.Value)
		}
		stamps = append(stamps, stamp{entry.Height, b.Header.Time.UnixNano(), len(v.Block)})
		blocks = append(blocks, b)
	}
	need(scan.Err())
	for k := range states {
		put(k)
	}
	lastSource := map[string]uint64{}
	for _, b := range blocks {
		for _, t := range b.Body {
			x, y := states[t.Sender], states[t.Recipient]
			if belongs(t.Sender) {
				prev, ok := lastSource[t.Sender]
				if strictNonce && t.Nonce != x.Nonce || ok && prev >= t.Nonce {
					panic("sender order inversion")
				}
				lastSource[t.Sender] = t.Nonce
				x.Balance.Sub(x.Balance, t.Value)
				x.Nonce++
				if x.Balance.Sign() < 0 {
					panic("negative balance")
				}
				put(t.Sender)
			}
			if belongs(t.Recipient) {
				y.Balance.Add(y.Balance, t.Value)
				put(t.Recipient)
			}
		}
		outer := trie.NewEmpty(trie.NewDatabase(rawdb.NewMemoryDatabase()))
		for g, tr := range trees {
			need(outer.Update([]byte{byte(g)}, tr.Hash().Bytes()))
		}
		want := outer.Hash()
		if multi {
			want = trees[0].Hash()
		}
		if !bytes.Equal(want.Bytes(), b.Header.StateRoot) {
			panic("independently replayed root differs")
		}
	}
	need(json.NewEncoder(os.Stdout).Encode(struct {
		Blocks                 []stamp
		Transactions, Accounts int
		InputOrderChecked      bool
	}{stamps, len(seen), len(states), true}))
}
