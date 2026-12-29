//go:build upstreamv1

// Built in a temporary copy of the formal benchmark by replay.py.
package main

func (c *loadConfig) fullReportPolicy() bool {
	return c.Grouping == "components" || c.Grouping == "equal"
}

func (s *loadSim) equalTasks(w *loadWindow, a *planningWorkspace) []loadTask {
	// Fix every boundary before inspecting any account. Slice positions refer
	// to the ledger order, independently of how the transactions are numbered.
	var bins [committees][]int
	n := len(w.ids)
	for j := range bins {
		bins[j] = w.ids[j*n/committees : (j+1)*n/committees]
	}
	tasks := laneTasks(bins)
	w.schedule = planStats{
		Policy: "equal", Capacity: s.cfg.TaskCapacity, FullReportEdges: true,
		NodesByTask: make([]int, len(tasks)),
	}

	// Only wire the fixed tasks to their input versions and snapshot proofs.
	// No component search, rank computation, candidate scoring or delegation.
	for pos, id := range w.ids {
		a.index[id] = pos
		tx := s.input.tx[id]
		a.keys[pos] = [2]int{tx.from, tx.to}
	}
	d := versionDAG{ids: w.ids, index: a.index, scratch: a}
	d.link(tasks, &w.schedule)
	a.countOpenings(tasks)
	for i := range tasks {
		t := &tasks[i]
		t.openingBytes = openingSize(t.opens, t.proofParents)
	}
	return tasks
}
