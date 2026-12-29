package main

import (
	"encoding/json"
	"fmt"
	"io"
)

// Each PID has independent ordinary and storage channels, in each direction.
// Occupancy is service time only. The common observation interval ends when
// the event queue drains, including traffic after the last publication.
type replicaOccupancy struct {
	PID                                                       int
	CPUNS, SendNS, ReceiveNS, StorageSendNS, StorageReceiveNS int64
}

func (r *loadResources) occupancy(first, count int) []replicaOccupancy {
	result := make([]replicaOccupancy, count)
	for i := range result {
		p := first + i
		result[i] = replicaOccupancy{p, r.cpuNS[p], r.linkNS[2*p], r.rxNS[2*p], r.linkNS[2*p+1], r.rxNS[2*p+1]}
	}
	return result
}

// Freeze the calibrated prices for all paired measurements at this topology.
type streamPrices struct {
	Committees, Members int
	HashAlgorithm       string
	Costs               placementCosts
}

func writeStreamPrices(w io.Writer) error {
	cal := calibrateHash()
	costs, err := calibratePlacement(&cal)
	if err != nil {
		return err
	}
	return json.NewEncoder(w).Encode(streamPrices{committees, members, cal.Algorithm, costs})
}
func loadStreamPrices(path string) (placementCosts, error) {
	if path == "" {
		cal := calibrateHash()
		return calibratePlacement(&cal)
	}
	var p streamPrices
	if err := readJSON(path, &p, true); err != nil {
		return placementCosts{}, err
	}
	c := p.Costs
	if p.Committees != committees || p.Members != members || p.HashAlgorithm != hashAlgorithm || c.LeafNS <= 0 || c.ParentNS <= 0 || c.DigestNSPerByte < 0 || c.StoreOtherNSPerByte < 0 || c.WorkerOtherNSPerByte < 0 {
		return placementCosts{}, fmt.Errorf("invalid pricing for %d x %d", committees, members)
	}
	return c, nil
}
