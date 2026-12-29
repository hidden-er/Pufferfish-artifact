package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// The comparison starts after the OC has received three valid sections for
// three distinct rounds. Both schedules sign and verify the same section data.
type orderSection struct {
	body   []byte
	hashNS float64
	check  func([]byte) error
}

func slotSections(cfg deployment, keys *simKeys, cal *hashCalibration) ([]orderSection, error) {
	stride := 4 * cfg.Span
	if fixtureWidth*stride > 1<<maxHeight {
		return nil, fmt.Errorf("three disjoint input batches exceed tree key capacity")
	}
	payers := make([]uint64, fixtureWidth*stride)
	for task := range committees {
		for i := 0; i < 3*cfg.Span; i++ {
			payers[task*stride+i] = 100
		}
	}
	parent := snapshot{treeFromValues(payers), treeFromValues(make([]uint64, len(payers)))}
	newBatch := func(bank int) *distributedWindow {
		w := makeWindowLayout(workload{cfg.Span, stride}, layouts["mixed"])
		w.initial = &parent
		for t := range w.tasks {
			for i := range w.tasks[t] {
				tx := &w.tasks[t][i]
				tx.payer += bank * cfg.Span
				tx.recipient += bank * cfg.Span
			}
		}
		w.scope = packetDigest(digest{}, batchUpdate, bank, encodeInputs(&w))
		ws := newWorkspace(fixtureWidth * stride)
		return &distributedWindow{w: w, mode: batchUpdate, collectKV: true, keys: keys, cal: cal, scratch: &ws}
	}
	latest := newBatch(2)
	_, proof, err := witnessed(latest, cfg, encodeInputs(&latest.w))
	if err != nil {
		return nil, err
	}
	inputBody := encodeInputs(&latest.w)
	expected := make([]digest, committees)
	width := len(inputBody) / committees
	for t := range expected {
		expected[t] = packetDigest(latest.w.scope, batchUpdate, t, inputBody[t*width:(t+1)*width])
	}
	input := orderSection{body: proof, check: func(data []byte) error {
		if err := verifyWitnesses(data, keys); err != nil {
			return err
		}
		for t, h := range expected {
			at := t * (32 + quorum + signatureBytes)
			if !bytes.Equal(data[at:at+32], h[:]) {
				return fmt.Errorf("unbound witness")
			}
		}
		return nil
	}}
	middle := newBatch(1)
	if err := middle.run(cfg, nil); err != nil {
		return nil, err
	}
	var updates orderSection
	for t := range committees {
		c := middle.stored[t]
		updates.body = append(updates.body, c.packet...)
		for _, id := range c.ids {
			updates.body = append(updates.body, byte(id))
		}
		updates.hashNS += cal.packetNS(len(c.packet) - signatureBytes)
	}
	updates.check = func(data []byte) error {
		for t := range committees {
			n := signatureBytes + len(middle.w.tasks[t])*writeBytes
			if len(data) < n+quorum {
				return fmt.Errorf("short update list")
			}
			c := simCertificate{packet: data[:n]}
			for j := range c.ids {
				c.ids[j] = int(data[n+j])
			}
			if err := c.verify(&middle.w, t, batchUpdate, keys); err != nil {
				return err
			}
			data = data[n+quorum:]
		}
		if len(data) != 0 {
			return fmt.Errorf("trailing update records")
		}
		return nil
	}
	earliest := newBatch(0)
	owner := ownerRun{distributedWindow: earliest, cfg: cfg}
	earliest.prefetchOwner = owner.prefetch
	if err := earliest.run(cfg, nil); err != nil {
		return nil, err
	}
	if err := owner.route(); err != nil {
		return nil, err
	}
	earliest.net = networkFor(cfg)
	owner.dispatch()
	earliest.net.drain()
	if earliest.err != nil {
		return nil, earliest.err
	}
	ref := serialReference(&earliest.w)
	if owner.roots != [2]digest{ref.debits.nodes[1], ref.credits.nodes[1]} {
		return nil, fmt.Errorf("root fixture differs from serial execution")
	}
	earliest.publication.slot.roots = owner.roots
	evidence := owner.evidence()
	hashNS, err := owner.validateEvidence(evidence, false, nil)
	if err != nil {
		return nil, err
	}
	root := orderSection{hashNS: hashNS}
	for _, h := range owner.roots {
		root.body = append(root.body, h[:]...)
	}
	root.body = append(root.body, evidence...)
	root.check = func(data []byte) error {
		if len(data) < 64 || !bytes.Equal(data[:32], owner.roots[0][:]) || !bytes.Equal(data[32:64], owner.roots[1][:]) {
			return fmt.Errorf("invalid root record")
		}
		_, err := owner.validateEvidence(data[64:], false, nil)
		return err
	}
	return []orderSection{input, updates, root}, nil
}

type slotMeasurement struct {
	FrameNS         int64
	NS              int64
	Messages, Bytes int
}

func measureSections(s *distributedWindow, cfg deployment, sections []orderSection, indices []int) (slotMeasurement, error) {
	started := time.Now()
	var body []byte
	var extra float64
	for _, id := range indices {
		part := sections[id]
		body = append(body, byte(id))
		body = binary.BigEndian.AppendUint32(body, uint32(len(part.body)))
		body = append(body, part.body...)
		extra += part.hashNS
	}
	frameNS := time.Since(started).Nanoseconds()
	validate := func() error {
		data := body
		for _, id := range indices {
			if len(data) < 5 || int(data[0]) != id {
				return fmt.Errorf("unexpected section")
			}
			n := int(binary.BigEndian.Uint32(data[1:]))
			data = data[5:]
			if len(data) < n {
				return fmt.Errorf("incomplete section")
			}
			if err := sections[id].check(data[:n]); err != nil {
				return err
			}
			data = data[n:]
		}
		if len(data) > 0 {
			return fmt.Errorf("trailing proposal data")
		}
		return nil
	}
	phase, err := agreement(s, cfg, body, validate, extra)
	m := slotMeasurement{FrameNS: frameNS, NS: phase.NS + frameNS, Messages: len(phase.Messages)}
	for _, packet := range phase.Messages {
		m.Bytes += packet.Bytes
	}
	return m, err
}

func runSlotComparison(path, out string) error {
	var cfg deployment
	if err := readJSON(path, &cfg, true); err != nil {
		return err
	}
	if err := cfg.validate(); err != nil {
		return err
	}
	if len(cfg.Layouts) != 1 || cfg.Layouts[0] != "mixed" || len(cfg.Depths) != 1 || cfg.Depths[0] != 1 {
		return fmt.Errorf("slot comparison uses mixed, disjoint input banks")
	}
	cal := calibrateHash()
	keys := makeSimKeys()
	parts, err := slotSections(cfg, &keys, &cal)
	if err != nil {
		return err
	}
	s := distributedWindow{keys: &keys, cal: &cal}
	type pair struct {
		Separate [3]slotMeasurement
		Joint    slotMeasurement
	}
	var rows []pair
	for i := -cfg.Warmups; i < cfg.Samples; i++ {
		var row pair
		for turn := 0; turn < 2; turn++ {
			if (i+cfg.Warmups+turn)%2 == 0 {
				for j := range parts {
					row.Separate[j], err = measureSections(&s, cfg, parts, []int{j})
					if err != nil {
						return err
					}
				}
			} else {
				row.Joint, err = measureSections(&s, cfg, parts, []int{0, 1, 2})
				if err != nil {
					return err
				}
			}
		}
		if i >= 0 {
			rows = append(rows, row)
		}
	}
	report := struct {
		Config       deployment
		SectionBytes []int
		Calibration  hashCalibration
		Pairs        []pair
	}{cfg, []int{len(parts[0].body), len(parts[1].body), len(parts[2].body)}, cal, rows}
	raw, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	if err = os.Mkdir(out, 0755); err != nil {
		return err
	}
	dest := filepath.Join(out, "slots.json")
	if err = os.WriteFile(dest, raw, 0644); err != nil {
		os.Remove(dest)
		os.Remove(out)
	}
	return err
}
