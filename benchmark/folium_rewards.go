package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"time"

	"github.com/ethereum/go-ethereum/common"
)

// A fresh pair-specific hash lock is needed after a successful block reveals its
// preimage. This experiment uses one funded cooperation per active batch and
// the successful proposer path of the paper's Algorithms 1–3.
type foliumTerms struct {
	Height                  uint64
	Group                   uint16
	Lock                    digest
	Subsidy, Pledge, Reward uint64
}
type foliumContractJob struct {
	Job   HistoricalJob
	Terms foliumTerms
}
type foliumLock struct {
	terms               foliumTerms
	secret              digest
	proofAccepted, paid bool
}

func openFoliumLock(height uint64, group int) *foliumLock {
	t := &foliumLock{}
	if _, e := rand.Read(t.secret[:]); e != nil {
		panic(e)
	}
	lock := keccak256(t.secret[:])
	t.terms = foliumTerms{Height: height, Group: uint16(group), Lock: lock, Subsidy: 1, Pledge: 1, Reward: 1}
	return t
}
func (t *foliumLock) completeProof() {
	if t.proofAccepted || t.terms.Pledge == 0 {
		panic("duplicate pledge release")
	}
	t.terms.Pledge = 0
	t.proofAccepted = true
}
func (t *foliumLock) claim(height uint64, matched common.Hash, confirmed common.Hash, reveals []byte) error {
	if !t.proofAccepted || t.paid || height != t.terms.Height || matched != confirmed || t.terms.Reward == 0 {
		return fmt.Errorf("reward is not claimable")
	}
	if len(reveals)%34 != 0 {
		return fmt.Errorf("invalid disclosure list")
	}
	for len(reveals) > 0 {
		g := binary.BigEndian.Uint16(reveals)
		r := reveals[2:34]
		reveals = reveals[34:]
		if g != t.terms.Group {
			continue
		}
		if keccak256(r) != t.terms.Lock {
			return fmt.Errorf("wrong reward preimage")
		}
		t.paid = true
		t.terms.Reward = 0
		return nil
	}
	return fmt.Errorf("missing reward preimage")
}

type foliumRewardVote struct {
	signer    int
	signature []byte
}

func checkRewardCertificate(scope []byte, votes []foliumRewardVote, keys *simKeys, id common.Hash) error {
	if len(scope) != 105 || scope[40] != 'T' || !bytes.Equal(scope[8:40], id[:]) || len(votes) != orderQuorum {
		return fmt.Errorf("invalid confirmed header scope")
	}
	tag := keccak256(scope)
	var seen [orderReplicas]bool
	for _, vote := range votes {
		i := vote.signer
		if i < 0 || i >= orderReplicas || seen[i] || !ed25519.Verify(keys[orderPID+i].Public().(ed25519.PublicKey), tag[:], vote.signature) {
			return fmt.Errorf("invalid reward confirmation vote")
		}
		seen[i] = true
	}
	return nil
}
func (s *loadSim) claimFoliumRewards(w *loadWindow, scope []byte, votes []foliumRewardVote) {
	b := &s.nativeFolium.Blocks[w.id]
	active := 0
	for _, l := range b.Lanes {
		if l.contract != nil {
			active++
		}
	}
	done := threshold(active, func() { w.claimedAt = s.net.now })
	for g, l := range b.Lanes {
		if l.contract == nil {
			continue
		}
		pid := g * members
		s.send("ConfirmedRewardHeader", publisherPID, pid, len(b.disclosureHeader)+len(scope)+len(votes)*65, func() {
			start := time.Now()
			h, reveals, hash := s.input.wire.readRewardHeader(b.disclosureHeader)
			if err := checkRewardCertificate(scope, votes, s.keys, hash); err != nil {
				panic(err)
			}
			if err := l.contract.claim(h, hash, b.Block, reveals); err != nil {
				panic(err)
			}
			s.work(pid, "redeem_confirmed_reward", s.measured(start), done)
		})
	}
}
