package main

import (
	"time"
)

const hashAlgorithm = "Keccak-256"

type hashCalibration struct {
	Algorithm          string          `json:"algorithm"`
	LeafNS             float64         `json:"leaf_ns_per_call"`
	ParentNS           float64         `json:"parent_ns_per_call"`
	PacketNSByMaterial map[int]float64 `json:"packet_ns_per_call_by_material_bytes"`
}

var hashTimingSink digest

func benchmarkHashCall(run func() digest, iterations int) float64 {
	run()
	var samples [5]float64
	for sample := range samples {
		start := time.Now()
		var result digest
		for range iterations {
			result = run()
		}
		elapsed := time.Since(start)
		hashTimingSink = result
		samples[sample] = float64(elapsed) / float64(iterations)
	}
	return distribution(samples[:]).P50
}

func calibrateHash() hashCalibration {
	var leafInput [leafHashInputBytes]byte
	var parentInput [parentHashInputBytes]byte
	return hashCalibration{
		Algorithm:          hashAlgorithm,
		LeafNS:             benchmarkHashCall(func() digest { return keccak256(leafInput[:]) }, 50000),
		ParentNS:           benchmarkHashCall(func() digest { return keccak256(parentInput[:]) }, 50000),
		PacketNSByMaterial: make(map[int]float64),
	}
}

func (c *hashCalibration) packetNS(size int) float64 {
	if cost, ok := c.PacketNSByMaterial[size]; ok {
		return cost
	}
	payload := make([]byte, size)
	iterations := max(256, (4<<20)/(size+digestSize+2))
	cost := benchmarkHashCall(func() digest { return packetDigest(digest{}, batchUpdate, 0, payload) }, iterations)
	c.PacketNSByMaterial[size] = cost
	return cost
}

func (c *hashCalibration) treeNS(leaves, parents int) float64 {
	return float64(leaves)*c.LeafNS + float64(parents)*c.ParentNS
}
