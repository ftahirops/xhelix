package cagearm

// SliceOwners maps the policy cgroup id of every armed workload's receipt to
// the workload name. The kernel's verdict counters are keyed by the cgroup
// whose policy decided (the cage slice), so this is how a denial is
// attributed to a workload. It reads receipts only: no kernel verification,
// so it is cheap enough to call on every poll. A receipt that cannot be read
// is skipped (its workload simply has no attribution until it is readable).
func (a *Armer) SliceOwners() map[uint64]string {
	out := map[uint64]string{}
	for _, name := range a.ReceiptWorkloads() {
		rec, err := a.load(name)
		if err != nil {
			continue
		}
		id := rec.Receipt.CGroupID
		if id == 0 {
			id = rec.SliceID
		}
		if id != 0 {
			out[id] = name
		}
	}
	return out
}
