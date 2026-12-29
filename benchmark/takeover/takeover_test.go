package takeover

import (
	"crypto/ed25519"
	"reflect"
	"testing"
)

func TestColdDAG(t *testing.T) {
	graph := [][]int{nil, {0}, {0}, {1, 2}, {0, 3}}
	parents := func(i int) []int { return graph[i] }
	state := func(i int) Evidence { return []Evidence{DigestOnly, Missing, CertifiedValue, Missing, Missing}[i] }
	want := []Step{{0, DigestOnly}, {1, Missing}, {3, Missing}, {4, Missing}}
	if !reflect.DeepEqual(Repair(4, parents, state), want) {
		t.Fatal("recovery order or cutoff")
	}
	if !reflect.DeepEqual(Repair(2, parents, state), []Step{{2, CertifiedValue}}) {
		t.Fatal("unnecessary replay")
	}
}

func TestViewChange(t *testing.T) {
	task := Task{Scope: ID{1}, Backup: 2}
	keys := map[int]ed25519.PrivateKey{}
	roster := func(start int) Roster {
		r := Roster{}
		for i := start; i < start+4; i++ {
			pub, priv, _ := ed25519.GenerateKey(nil)
			r[i] = pub
			keys[i] = priv
		}
		return r
	}
	v := Verifier{task, roster(0), roster(4), roster(8), 3, 3}
	sign := func(start int, msg []byte) Proof {
		p := Proof{}
		for i := start; i < start+3; i++ {
			p[i] = ed25519.Sign(keys[i], msg)
		}
		return p
	}
	id := ID{9}
	old, fresh, grant := sign(0, v.Vote(id, false)), sign(4, v.Vote(id, true)), sign(8, v.Grant())
	if !v.Verify(id, old, nil) || !v.Verify(id, fresh, grant) || v.Verify(id, fresh, nil) || v.Verify(id, old, grant) || v.Verify(ID{2}, fresh, grant) {
		t.Fatal("view or digest confusion")
	}
	for _, bad := range []Task{{ID{3}, 2}, {ID{1}, 3}} {
		if v.Verify(id, fresh, sign(8, bad.Grant())) {
			t.Fatal("grant substitution")
		}
	}
	delete(fresh, 6)
	fresh[1] = old[1]
	if v.Verify(id, fresh, grant) {
		t.Fatal("mixed roster")
	}
	var p Progress
	if !p.Authorize() || p.Authorize() {
		t.Fatal("second grant")
	}
	if ok, err := p.AcceptVerified(id); !ok || err != nil {
		t.Fatal("valid first result")
	}
	if ok, err := p.AcceptVerified(id); ok || err != nil {
		t.Fatal("duplicate delivery")
	}
	for _, d := range []ID{{8}, id} {
		if _, err := p.AcceptVerified(d); err == nil {
			t.Fatal("unfrozen conflict")
		}
	}
}
