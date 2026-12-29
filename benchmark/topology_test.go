package main

import "testing"

func TestExecutionAndControlTopology(t *testing.T) {
	keys := makeSimKeys()
	s := loadSim{name: "ours", cfg: loadConfig{WorkerHosts: committees}, keys: &keys}
	if orderReplicas != 4 || orderQuorum != 3 || storeReplicas != 3 || publisherPID+1 != committees*members+8 || len(keys) > 256 {
		t.Fatal("invalid service roles or replica identifier range")
	}
	if f := (members - 1) / 3; members != 3*f+1 || quorum != 2*f+1 {
		t.Fatal("execution threshold must follow execution group size")
	}
	var leaders, roles [committees]int
	for g := range committees {
		v := s.taskVerifier(digest{}, g)
		if len(v.Primary) != members || len(v.Replacement) != members || len(v.Authority) != orderReplicas || v.Threshold != quorum || v.ControlThreshold != orderQuorum {
			t.Fatalf("inconsistent signer set or certificate threshold on lane %d", g)
		}
		seen := map[int]bool{}
		for i := range members {
			h := s.host(g*members + i)
			if seen[h] {
				t.Fatalf("duplicate host %d in committee %d", h, g)
			}
			seen[h] = true
			roles[h]++
			if i == 0 {
				leaders[h]++
			}
		}
	}
	for h := range committees {
		if roles[h] != members || (committees != 10 && leaders[h] != 1) {
			t.Fatalf("uneven execution deployment: roles %v leaders %v", roles, leaders)
		}
	}
	s.name = "Folium"
	for h := range committees {
		if s.host(h*members) != h {
			t.Fatalf("misplaced Folium follower %d", h)
		}
	}
	for pid := storagePID; pid <= publisherPID; pid++ {
		if s.host(pid) != pid {
			t.Fatalf("service pid %d shares an execution host", pid)
		}
	}
}
