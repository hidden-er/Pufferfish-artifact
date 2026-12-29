package main

import (
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"slices"
	"sort"
)

type loadFootprint struct {
	DrainNS                                                 int64
	Ordering, Storage                                       []replicaOccupancy
	Accounts, StateValueBytes, MaxActiveAccountReservations int
	HomeAccounts, HomeStateValueBytes                       [committees]int
	WireByKind                                              map[string][2]int64
}
type blockCausality struct {
	RewardsDoneNS                                                                 int64 `json:",omitempty"`
	PaidFollowers                                                                 int   `json:",omitempty"`
	RewardHeaderBytes                                                             int   `json:",omitempty"`
	ReplyReadyNS, ReplyReleasedNS                                                 int64 `json:",omitempty"`
	LocalArchiveEndNS                                                             int64 `json:",omitempty"`
	Window                                                                        int
	ProposalNS, AllRepliesNS, MatchedNS, SealedNS, BroadcastNS, QCNS, PublishedNS int64
	FollowerActions                                                               []int
}
type taskCausality struct {
	Schedule                                                                           planStats
	PlanHash, StateRoot, Manifest                                                      string
	OrderDispatchedNS                                                                  int64
	PrepAtNS, PlanReadyNS, InputsDeliveredNS, InputQCNS, FirstExecutionNS, PublishedNS int64
	Window                                                                             int
	Transactions                                                                       [committees]int
	DelegatedRoots, MaterialBytes, BoundaryProofBytes                                  int
}
type loadResult struct {
	PorygonPool       *porygonPoolStats `json:",omitempty"`
	RangePlan         *foliumRangePlan  `json:",omitempty"`
	InputHash         string            `json:",omitempty"`
	PeakProposalBytes int               `json:",omitempty"`
	FoliumBlocks      []blockCausality  `json:",omitempty"`
	TaskWindows       []taskCausality   `json:",omitempty"`
	Folium            *foliumCounters   `json:",omitempty"`
	Mixed             *loadMixedResult  `json:",omitempty"`
	Protocol          string
	Config            loadConfig
	FinalRoot         string
	Resources         *loadFootprint  `json:",omitempty"`
	SenderOrder       *loadNonceStats `json:",omitempty"`

	TreeIndexBytes, DelegatedMaterialBytes                             int
	RegroupedWindows, SumTaskDepth, SumTaskEdges                       int `json:",omitempty"`
	Committed, Attempted, RejectedPrior, RejectedSame                  int
	Slots, JointSlots, PeakActive, PeakQueue, UnpublishedAtLastArrival int

	DrainedTPS, CentralTPS, WhileOfferedTPS                     float64
	P50MS, P95MS, P99MS, IngressP95MS                           float64
	BroadcastP50MS, BroadcastP95MS, LeaderQCP50MS, DurableP50MS float64
	CPUBusiestFraction, LinkBusiestFraction                     float64

	Messages, Bytes, CPUQueueNS, LinkQueueNS int64
	LastArrivalNS, LastPublicationNS         int64
	Publications                             []loadMark
	EndpointMarks                            [][5]int64 `json:",omitempty"`
	PublishedNS, FirstDispatchNS             []int64    `json:",omitempty"`
}

func loadQ(data []int64, q float64) float64 {
	p := q * float64(len(data)-1)
	lo := int(p)
	hi := min(lo+1, len(data)-1)
	return float64(data[lo]) + float64(data[hi]-data[lo])*(p-float64(lo))
}
func measureLoad(in *loadInput, cfg loadConfig, proto string, model loadModel, costs *placementCosts) (loadResult, error) {
	if proto == "Folium" && cfg.FoliumFollowers > 16 && in.rangePlan == nil {
		if !cfg.Causal || cfg.FoliumFollowers > committees {
			return loadResult{}, fmt.Errorf("byte ranges require the causal Folium adapter and one follower per available range")
		}
		local := *in
		local.rangePlan = fixedFoliumRanges(in, cfg.FoliumFollowers)
		in = &local
	}
	res := loadResources{cpuFree: map[int]int64{}, cpuNS: map[int]int64{}, linkNS: map[int]int64{}}
	if cfg.ResourceDetail {
		res.byKind = map[string][2]int64{}
		res.rxNS = make(map[int]int64)
	}
	keys := makeSimKeys()
	s := loadSim{
		cfg:           cfg,
		name:          proto,
		input:         in,
		keys:          &keys,
		costs:         costs,
		service:       model[proto],
		locks:         map[int]int{},
		foliumReady:   map[int]*loadWindow{},
		staged:        newLoadLedger(in.opening),
		committed:     newLoadLedger(in.opening),
		followers:     slices.Clone(in.opening),
		completions:   make([]int64, cfg.Total),
		firstDispatch: make([]int64, cfg.Total),
	}
	if cfg.Causal && in.wire == nil {
		if newWireCodec == nil {
			return loadResult{}, fmt.Errorf("build the causal experiment using its pinned v1 module")
		}
		in.wire = newWireCodec(in)
		scope, e := hex.DecodeString(foliumInputID(in))
		if e != nil {
			return loadResult{}, e
		}
		copy(in.scope[:], scope)
	}
	if proto == "Folium" {
		var err error
		s.nativeFolium, err = lookupFolium(in, cfg, false)
		if err != nil {
			return loadResult{}, err
		}
	}
	if cfg.Causal && proto == "Folium" {
		var parent [32]byte
		for i := range s.nativeFolium.Blocks {
			b := &s.nativeFolium.Blocks[i]
			first := i * cfg.Batch
			ids := make([]int, min(cfg.Batch, len(in.tx)-first))
			for j := range ids {
				ids[j] = first + j
			}
			var blockBytes []byte
			if cfg.FoliumContract {
				b.Block, blockBytes, b.SealNS, b.ValidateNS, b.disclosureHeader = in.wire.sealReward(ids, i+1, parent, b.State, b.disclosures)
			} else {
				b.Block, blockBytes, b.SealNS, b.ValidateNS = in.wire.seal(ids, i+1, parent, b.State)
			}
			b.BodyBytes = len(blockBytes)
			if cfg.VoterArchives {
				foliumArchivePayload(in, ids, b, blockBytes)
			}
			parent = b.Block
		}
	}
	if cfg.Record && (cfg.AuditNonce || cfg.SenderNonce) {
		s.nonces.attemptsByID = make([]int, cfg.Total)
		s.nonces.deferredByID = make([]int, cfg.Total)
		s.nonces.lastRetryByID = make([]int64, cfg.Total)
	}
	if cfg.SenderNonce {
		s.nonces.waiting = map[int]map[uint64]int{}
		s.nonces.inputs = map[int]*loadWindow{}
	}
	if cfg.RetryCapNS > 0 {
		s.retryCount = make([]int, cfg.Total)
	}
	// The native fixture encodes positions in 16 bits. This ledger may span
	// more accounts, in which case all positions on its wire use 32 bits.
	ledgerCosts := *costs
	if s.staged.leaves > 1<<15 {
		ledgerCosts.indexExtraBytes = 2
	}
	s.costs = &ledgerCosts
	s.geometry = make([]uint64, s.staged.leaves)
	s.net = simNetwork{bps: cfg.LinkBPS, storageBPS: cfg.StorageBPS, propagation: cfg.PropagationNS, free: map[int]int64{}, resources: &res}
	if cfg.Causal {
		s.net.transportSelf = cfg.NativeChain
		s.net.rxFree = map[int]int64{}
		s.net.framedProposals = true
	}
	if proto == "Porygon" && cfg.Causal && cfg.SenderNonce && cfg.CrossPercent != nil && cfg.Retry == "retry" && !cfg.PorygonEagerBatches {
		s.pool = &porygonPool{held: make(map[int]int), uses: make(map[int]int), next: make([]uint64, len(in.opening)), arrivedAt: make([]int64, cfg.Total), reasons: make([]byte, cfg.Total)}
		s.pool.readyAt = make([]int64, cfg.Total)
		s.pool.orderWait = make([]int64, cfg.Total)
		s.pool.lastAccountQC = make([]int64, len(in.opening))
		if s.pgFeature("joined") {
			s.pool.creditByTx = make([]*int, cfg.Total)
		}
		for i, a := range in.opening {
			s.pool.next[i] = a.nonce
		}
	}
	for i := range s.firstDispatch {
		s.firstDispatch[i] = -1
	}
	for i := 0; i < cfg.Total; i += cfg.Batch {
		first, stop := i, min(i+cfg.Batch, cfg.Total)
		s.net.at(s.arrival(stop-1), func() {
			ids := make([]int, stop-first)
			for j := range ids {
				ids[j] = first + j
			}
			enqueue := func() { s.waiting = append(s.waiting, ids...); s.pump() }
			if s.pool != nil {
				s.send("SubmitBatch", publisherPID+1, storagePID, loadBytes(in, ids), func() {
					for _, id := range ids {
						s.pool.arrivedAt[id] = s.net.now
					}
					enqueue()
				})
			} else {
				enqueue()
			}
		})
	}
	s.net.drain()
	if (s.pool != nil && (len(s.pool.held) != 0 || s.pool.scanning)) || s.nonces.pending != 0 || len(s.nonces.inputs) != 0 || s.active != 0 || s.busy || len(s.waiting)+len(s.lReady)+len(s.uReady)+len(s.tReady)+len(s.ordered)+len(s.foliumReady)+len(s.locks)+len(s.foliumQueued) != 0 || s.nextRoot != len(s.rootJobs) {
		return loadResult{}, fmt.Errorf("simulation did not drain")
	}
	sortTime := make([]int64, 0, cfg.Total)
	lat := make([]int64, 0, cfg.Total)
	ing := make([]int64, 0, cfg.Total)
	result := loadResult{
		RegroupedWindows:  s.regrouped,
		SumTaskDepth:      s.depthSum,
		SumTaskEdges:      s.edgeSum,
		Config:            cfg,
		Protocol:          proto,
		Attempted:         s.attempts,
		RejectedPrior:     s.crossReject,
		RejectedSame:      s.sameReject,
		Slots:             s.slots,
		JointSlots:        s.joint,
		PeakActive:        s.peakActive,
		PeakQueue:         s.peakWaiting,
		Messages:          res.messages,
		Bytes:             res.bytes,
		CPUQueueNS:        res.cpuWait,
		LinkQueueNS:       res.wireWait,
		LastArrivalNS:     s.arrival(cfg.Total - 1),
		LastPublicationNS: s.latestPublication,
	}
	if cfg.Causal {
		if proto == "Folium" {
			result.RangePlan = in.rangePlan
		}
		result.InputHash = foliumInputID(in)
		result.PeakProposalBytes = res.peakProposalBytes
		for i, w := range s.rootJobs {
			if proto == "ours" {
				if w.orderSentAt < w.inputQC || w.firstExecution < w.orderSentAt || w.prepAt > w.planAt || w.planAt > w.firstExecution || i > 0 && w.firstExecution < result.TaskWindows[i-1].PublishedNS {
					return result, fmt.Errorf("task consumed an unpublished predecessor at window %d", w.id)
				}
				result.TaskWindows = append(result.TaskWindows, taskCausality{Schedule: w.schedule, PlanHash: hex.EncodeToString(w.planHash[:]), StateRoot: hex.EncodeToString(w.root[:]), Manifest: hex.EncodeToString(w.voterRecords[0][len(w.voterRecords[0])-32:]), Window: w.id, OrderDispatchedNS: w.orderSentAt, Transactions: w.taskCounts, DelegatedRoots: w.delegatedRoots, MaterialBytes: w.material, BoundaryProofBytes: w.boundaryProofBytes, PrepAtNS: w.prepAt, PlanReadyNS: w.planAt, InputsDeliveredNS: w.completedPrep, InputQCNS: w.inputQC, FirstExecutionNS: w.firstExecution, PublishedNS: s.completions[w.accepted[0]]})
			}
			if proto == "Folium" {
				b := blockCausality{Window: w.id, RewardsDoneNS: w.claimedAt, RewardHeaderBytes: len(s.nativeFolium.Blocks[w.id].disclosureHeader), LocalArchiveEndNS: w.localArchiveEnd, ReplyReadyNS: w.replyReady, ReplyReleasedNS: w.replyReleased, ProposalNS: w.proposed, AllRepliesNS: w.allAnswers, MatchedNS: w.matched, SealedNS: w.sealed, BroadcastNS: w.broadcastAt, QCNS: w.leaderQCAt, PublishedNS: s.completions[w.accepted[0]]}
				for _, l := range s.nativeFolium.Blocks[w.id].Lanes {
					b.FollowerActions = append(b.FollowerActions, l.AccountWrites)
					if l.contract != nil {
						if !l.contract.paid || b.RewardsDoneNS < b.QCNS {
							return result, fmt.Errorf("unconfirmed Folium payment at block %d", w.id)
						}
						b.PaidFollowers++
					}
				}
				if !(b.ProposalNS <= b.AllRepliesNS && b.AllRepliesNS <= b.MatchedNS && b.MatchedNS <= b.SealedNS && b.SealedNS <= b.BroadcastNS && b.BroadcastNS <= b.QCNS && b.QCNS <= b.PublishedNS) || i > 0 && b.ProposalNS < result.FoliumBlocks[i-1].QCNS {
					return result, fmt.Errorf("Folium proposal escaped required predecessor at block %d", w.id)
				}
				if cfg.VoterArchives && i > 0 && b.ProposalNS < result.FoliumBlocks[i-1].LocalArchiveEndNS {
					return result, fmt.Errorf("proposed before release of local archive hook")
				}
				if b.ReplyReadyNS > 0 && (b.ReplyReleasedNS-b.ReplyReadyNS != cfg.PauseFollowerNS || b.AllRepliesNS < b.ReplyReleasedNS) {
					return result, fmt.Errorf("matched before withheld worker receipt")
				}
				result.FoliumBlocks = append(result.FoliumBlocks, b)
			}
		}
	}
	if s.pool != nil {
		waits := make([]int64, cfg.Total)
		for i, start := range s.pool.arrivedAt {
			waits[i] = s.firstDispatch[i] - start
			if start < s.arrival(i) || waits[i] < 0 {
				return result, fmt.Errorf("invalid storage ingress timestamp at %d", i)
			}
		}
		slices.Sort(waits)
		slices.Sort(s.pool.orderWait)
		s.pool.stats.OrderWaitP95MS = loadQ(s.pool.orderWait, .95) / 1e6
		s.pool.stats.StorageWaitP50MS = loadQ(waits, .5) / 1e6
		s.pool.stats.StorageWaitP95MS = loadQ(waits, .95) / 1e6
		if cfg.Record {
			s.pool.stats.Ordered = s.pool.trace
		}
		result.PorygonPool = &s.pool.stats
	}
	if cfg.ResourceDetail {
		r := loadFootprint{Accounts: len(in.owners), MaxActiveAccountReservations: s.peakLocks, WireByKind: res.byKind}
		r.DrainNS = s.net.now
		r.Ordering = res.occupancy(orderPID, orderReplicas)
		r.Storage = res.occupancy(storagePID, storeReplicas)
		for i, a := range s.committed.accounts {
			bytes := 8 + len(a.balance.Bytes())
			r.StateValueBytes += bytes
			owner := in.owners[i]
			r.HomeAccounts[owner]++
			r.HomeStateValueBytes[owner] += bytes
		}
		result.Resources = &r
	}
	if cfg.SenderNonce || cfg.AuditNonce {
		audit := s.senderOrder()
		if cfg.SenderNonce && (audit.AdjacentInversions != 0 || (cfg.Retry == "retry" && audit.ReadyNotifications != audit.DeferredAttempts)) {
			return result, fmt.Errorf("sender order or notification accounting mismatch: %+v", audit)
		}
		result.SenderOrder = &audit
	}
	result.TreeIndexBytes = 2 + s.costs.indexExtraBytes
	if cfg.Causal && proto == "ours" {
		result.TreeIndexBytes = 4
	}
	for _, w := range s.rootJobs {
		result.DelegatedMaterialBytes += w.material
	}
	result.FinalRoot = hex.EncodeToString(s.committed.nodes[1][:])
	oracle := slices.Clone(in.opening)
	for id, t := range s.completions {
		if s.firstDispatch[id] < s.arrival(id) {
			return result, fmt.Errorf("early admission")
		}
		ing = append(ing, s.firstDispatch[id]-s.arrival(id))
		if t <= 0 {
			continue
		}
		if t < s.firstDispatch[id] {
			return result, fmt.Errorf("early completion")
		}
		sortTime = append(sortTime, t)
		lat = append(lat, t-s.arrival(id))
		applyLoadInput(oracle, in.tx[id])
		if t > result.LastArrivalNS {
			result.UnpublishedAtLastArrival++
		}
	}
	n := len(lat)
	result.Committed = n
	result.UnpublishedAtLastArrival += cfg.Total - n
	indexedGaps := 0
	if s.pool != nil {
		indexedGaps = s.pool.stats.IndexedNonceGaps
	}
	if n == 0 || newLoadLedger(oracle).nodes[1] != s.committed.nodes[1] || s.attempts != n+s.crossReject+s.sameReject+s.nonces.deferred+indexedGaps {
		return result, fmt.Errorf("publication accounting or terminal state mismatch")
	}
	if cfg.CrossPercent != nil {
		var err error
		result.Mixed, err = s.auditMixed(oracle)
		if err != nil {
			return result, err
		}
	}
	if (cfg.Retry == "retry" || proto != "Porygon") && (n != cfg.Total || s.committed.nodes[1] != in.expected) {
		return result, fmt.Errorf("successful workload did not converge")
	}
	var broad, cons, dur []int64
	for _, w := range s.rootJobs {
		if w.broadcastAt <= 0 || w.leaderQCAt < w.broadcastAt || w.durableAt <= 0 {
			return result, fmt.Errorf("bad endpoint clock")
		}
		pub := s.completions[w.accepted[0]]
		if pub < max(w.leaderQCAt, w.durableAt) {
			return result, fmt.Errorf("early checkpoint")
		}
		if cfg.Record {
			result.EndpointMarks = append(result.EndpointMarks, [5]int64{int64(w.id), w.broadcastAt, w.leaderQCAt, w.durableAt, pub})
		}
		for _, id := range w.accepted {
			a := s.arrival(id)
			broad = append(broad, w.broadcastAt-a)
			cons = append(cons, w.leaderQCAt-a)
			dur = append(dur, w.durableAt-a)
		}
	}
	slices.Sort(broad)
	slices.Sort(cons)
	slices.Sort(dur)
	result.BroadcastP50MS = loadQ(broad, .5) / 1e6
	result.BroadcastP95MS = loadQ(broad, .95) / 1e6
	result.LeaderQCP50MS = loadQ(cons, .5) / 1e6
	result.DurableP50MS = loadQ(dur, .5) / 1e6
	slices.Sort(sortTime)
	slices.Sort(lat)
	slices.Sort(ing)
	result.DrainedTPS = float64(n) * 1e9 / float64(s.latestPublication)
	start, end := sortTime[n/5], sortTime[4*n/5]
	rate := func(a, b int64) float64 {
		if b <= a {
			return 0
		}
		i := sort.Search(n, func(i int) bool { return sortTime[i] > a })
		j := sort.Search(n, func(i int) bool { return sortTime[i] > b })
		return 1e9 * float64(j-i) / float64(b-a)
	}
	result.CentralTPS = rate(start, end)
	result.WhileOfferedTPS = rate(result.LastArrivalNS/4, 3*result.LastArrivalNS/4)
	result.P50MS = loadQ(lat, .5) / 1e6
	result.P95MS = loadQ(lat, .95) / 1e6
	result.P99MS = loadQ(lat, .99) / 1e6
	result.IngressP95MS = loadQ(ing, .95) / 1e6
	for _, v := range res.cpuNS {
		result.CPUBusiestFraction = math.Max(result.CPUBusiestFraction, float64(v)/float64(s.net.now))
	}
	for _, v := range res.linkNS {
		result.LinkBusiestFraction = math.Max(result.LinkBusiestFraction, float64(v)/float64(s.net.now))
	}
	if cfg.Record {
		result.PublishedNS = s.completions
		result.FirstDispatchNS = s.firstDispatch
	}
	if s.nativeFolium != nil {
		result.Folium = s.nativeFolium.counters()
	}
	result.Publications = s.windows
	return result, nil
}

func readChainService(path string) ([]nativeStorePoint, error) {
	var rows []struct {
		nativeStoreObservation
		PayloadBytes int
	}
	if err := readJSON(path, &rows, true); err != nil {
		return nil, err
	}
	// Older files omitted the payload size and rotated eight probes per pass
	// after two warmups. New files identify each probe independently of order.
	legacySizes := [...]int{1 << 10, 4 << 10, 16 << 10, 64 << 10, 256 << 10, 1 << 20, 2 << 20, 4 << 20}
	if len(rows) < 2*len(legacySizes) {
		return nil, fmt.Errorf("incomplete v1 chain service calibration")
	}
	legacy := rows[0].PayloadBytes == 0
	type observations struct {
		sizes []int
		times []int64
	}
	bins := make(map[int]*observations)
	for i, row := range rows {
		size := row.PayloadBytes
		if legacy && size == 0 {
			n := len(legacySizes)
			size = legacySizes[(2+i/n+i%n)%n]
		} else if legacy || size <= 0 {
			return nil, fmt.Errorf("inconsistent v1 payload size at sample %d", i)
		}
		if row.Bytes < size {
			return nil, fmt.Errorf("invalid v1 chain body at sample %d", i)
		}
		if bins[size] == nil {
			bins[size] = &observations{}
		}
		b := bins[size]
		b.sizes = append(b.sizes, row.Bytes)
		for _, ns := range row.Nodes {
			if ns <= 0 {
				return nil, fmt.Errorf("invalid v1 chain service at sample %d", i)
			}
			b.times = append(b.times, ns)
		}
	}
	for _, size := range legacySizes {
		if bins[size] == nil {
			return nil, fmt.Errorf("missing v1 chain service probe for %d bytes", size)
		}
	}
	sizes := make([]int, 0, len(bins))
	for size := range bins {
		sizes = append(sizes, size)
	}
	slices.Sort(sizes)
	if !legacy && sizes[len(sizes)-1] < 8<<20 {
		return nil, fmt.Errorf("v1 chain service calibration needs an 8 MiB probe")
	}
	var curve []nativeStorePoint
	for _, size := range sizes {
		b := bins[size]
		if len(b.sizes) < 2 || len(b.sizes)*len(bins) != len(rows) {
			return nil, fmt.Errorf("incomplete v1 chain service calibration for %d bytes", size)
		}
		slices.Sort(b.sizes)
		slices.Sort(b.times)
		encoded := b.sizes[len(b.sizes)/2]
		if len(curve) > 0 && curve[len(curve)-1].Bytes >= encoded {
			return nil, fmt.Errorf("invalid v1 storage size series")
		}
		curve = append(curve, nativeStorePoint{encoded, int64(loadQ(b.times, .5))})
	}
	return curve, nil
}

func runSharedLoad(config, data, out, servicePath, storePath, pricePath string, onlyFolium bool, selected string) error {
	var cases []loadConfig
	var model loadModel
	if err := readJSON(config, &cases, true); err != nil {
		return err
	}
	if err := readJSON(servicePath, &model, false); err != nil {
		return err
	}

	if len(cases) > 0 && cases[0].Causal {
		for _, c := range cases {
			if !c.Causal {
				return fmt.Errorf("mixed calibration modes")
			}
		}
	}
	prices, err := loadStreamPrices(pricePath)
	if err != nil {
		return err
	}
	if len(cases) == 0 {
		return fmt.Errorf("empty experiment")
	}
	if _, err := os.Stat(out); err == nil {
		return fmt.Errorf("output exists: %s", out)
	} else if !os.IsNotExist(err) {
		return err
	}
	tmp, err := os.MkdirTemp(filepath.Dir(out), ".load-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	f, err := os.Create(filepath.Join(tmp, "cells.jsonl.gz"))
	if err != nil {
		return err
	}
	defer f.Close()
	z := gzip.NewWriter(f)
	writer := json.NewEncoder(z)
	chainService = nil
	if storePath != "" {
		chainService, err = readChainService(storePath)
		if err != nil {
			return err
		}
	}
	var in *loadInput
	last := ""
	cellCount := 0
	for index, c := range cases {
		if c.PorygonBlockLimit < 0 || c.PorygonBlockLimit > 0 && (c.PorygonPipeline != "" && c.PorygonPipeline != "joined" && c.PorygonPipeline != "full" && c.PorygonPipeline != "indices" && c.PorygonPipeline != "indices-eager" || !c.Causal || c.PorygonEagerBatches || c.PorygonSplitQueues || c.PorygonLegacyWire || c.Retry != "retry" || c.CrossPercent == nil) {
			return fmt.Errorf("block bound requires joint Porygon scheduling")
		}
		switch c.PorygonPipeline {
		case "", "v1", "proof", "lists", "witness", "joined", "full", "indices", "indices-eager":
		default:
			return fmt.Errorf("unknown Porygon pipeline %q", c.PorygonPipeline)
		}
		if c.VoterArchives && (!c.NativeChain || len(archiveService) == 0) {
			return fmt.Errorf("voter archives require native chain and calibrated storage")
		}
		if c.NativeChain && (!c.Causal || len(chainService) == 0) {
			return fmt.Errorf("native chain mode requires v1 chain service samples")
		}
		if c.Causal && (c.WorkerHosts < members || c.WorkerHosts > storagePID || c.TaskCapacity < (c.Batch+committees-1)/committees || !c.ReplicaConfirmations || !c.FoliumAtProposal || !c.FoliumCommitArchive || !c.SenderNonce) {
			return fmt.Errorf("causal comparison requires a bounded task plan, serial Folium proposals and a common publication endpoint")
		}
		if c.SlotPeriodNS < 0 || (c.NonceRoutePrefix && (c.CrossPercent == nil || !c.SenderNonce || c.NonceHeadOnly)) || !c.validCrossMix() || (c.NonceHeadOnly && !c.SenderNonce) || (c.Grouping != "" && c.Grouping != "components") || c.RetryDelayNS < 0 || (c.RetryCapNS != 0 && (c.RetryDelayNS == 0 || c.RetryCapNS < c.RetryDelayNS)) || c.CPUFactor <= 0 || c.SealNS < 0 || c.Total < 1 || c.Rate < 1 || c.Batch < 1 || c.Inflight < 1 || c.LinkBPS <= 0 || c.StorageBPS <= 0 || c.PropagationNS < 0 || c.Offset < 0 || (c.Cost != "p25" && c.Cost != "p50" && c.Cost != "p75") || (c.Retry != "retry" && c.Retry != "once") {
			return fmt.Errorf("invalid scenario %d", index)
		}
		k := fmt.Sprintf("%s/%d/%d/%d/%t/%d/%t", c.Pattern, c.Total, c.Batch, c.Offset, c.SharedRanges, c.AccountPairs, c.LedgerHashOrder)
		if c.CrossPercent != nil {
			k += fmt.Sprintf("/mixed/%d/%d", *c.CrossPercent, c.HistorySpan)
		}
		if k != last {
			in, err = readLoadInput(data, c)
			if err != nil {
				return err
			}
			last = k
		}
		protocols := []string{"ours", "Porygon", "Folium"}
		if c.Grouping == "components" {
			protocols = protocols[:1]
		} else if !c.Causal && (c.RetryDelayNS > 0 || (c.CrossPercent != nil && (c.NonceRoutePrefix || c.NonceHeadOnly))) {
			protocols = protocols[1:2]
		}
		if onlyFolium {
			if !slices.Contains(protocols, "Folium") {
				continue
			}
			protocols = []string{"Folium"}
		}
		if selected != "" {
			if onlyFolium || !slices.Contains(protocols, selected) {
				return fmt.Errorf("invalid ablation protocol %q", selected)
			}
			protocols = []string{selected}
		}
		for _, p := range protocols {
			activeInput := in
			if c.FoliumTrainedRanges && p == "Folium" {
				if c.FoliumFollowers < 1 || c.FoliumFollowers > committees {
					return fmt.Errorf("invalid number of fitted Folium ranges")
				}
				if !c.Causal || c.Offset < c.HistorySpan {
					return fmt.Errorf("training must precede held-out rows")
				}
				trainCfg := c
				trainCfg.Offset = 0
				prior, e := readLoadInput(data, trainCfg)
				if e != nil {
					return e
				}
				local := *in
				local.rangePlan = learnFoliumRanges(prior, in, c.FoliumFollowers, 0)
				activeInput = &local
			}
			r, err := measureLoad(activeInput, c, p, model, &prices)
			if err != nil {
				return fmt.Errorf("scenario %d %s: %w", index, p, err)
			}
			cellCount++
			if err = writer.Encode(r); err != nil {
				return err
			}
		}
	}
	if err = z.Close(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	fi, err := os.Open(data)
	if err != nil {
		return err
	}
	defer fi.Close()
	h := sha256.New()
	if _, err = io.Copy(h, fi); err != nil {
		return err
	}
	meta, err := json.MarshalIndent(map[string]any{"cells": cellCount, "dataset_sha256": hex.EncodeToString(h.Sum(nil)), "service_model": model, "placement_costs": prices, "chain_service": chainService, "cases": cases}, "", "  ")
	if err != nil {
		return err
	}
	if err = os.WriteFile(filepath.Join(tmp, "manifest.json"), meta, 0644); err != nil {
		return err
	}
	return os.Rename(tmp, out)
}
