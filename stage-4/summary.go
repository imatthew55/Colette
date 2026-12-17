package main

import (
	"math/bits"
	"sort"
)

func (fleet *state) indexScan(scan *scanMoment) {
	scan.firstEdit = sort.Search(len(fleet.coverage), func(index int) bool {
		return scan.date.before(fleet.coverage[index].date)
	})
	scan.active = make([]uint64, (len(fleet.advisories)+63)/64)
	for pkg, ver := range scan.running {
		for _, adv := range fleet.byPackage[pkg] {
			if !scan.date.before(adv.Published) && covered(adv.editAt(scan.date).spans, ver) {
				scan.active[adv.index/64] |= 1 << (adv.index % 64)
			}
		}
	}
}

type riskRule struct {
	before    day
	weight    int
	exploited bool
}

type deadlineBand struct {
	before day
	mask   []uint64
}

type fleetSummary struct {
	readTime
	rules                           []riskRule
	bands                           []deadlineBand
	active, late, accepted          []uint64
	editEnd                         int
	count, overdue, exploited, risk int
}

func (fleet *state) newSummary(view readTime) *fleetSummary {
	words := (len(fleet.advisories) + 63) / 64
	result := &fleetSummary{readTime: view, rules: make([]riskRule, len(fleet.advisories)),
		active: make([]uint64, words), late: make([]uint64, words), accepted: make([]uint64, words)}
	result.editEnd = sort.Search(len(fleet.coverage), func(index int) bool {
		return view.date.before(fleet.coverage[index].date)
	})
	byDelay := make(map[int64]int)
	for _, adv := range fleet.advisories {
		if view.date.before(adv.Published) {
			continue
		}
		severity := adv.editAt(view.date).severity
		delay := fixDelay(severity)
		index, found := byDelay[delay]
		if !found {
			cutoff := view.date.add(-delay)
			if cutoff[0] == '-' {
				cutoff = "0"
			}
			index = len(result.bands)
			byDelay[delay] = index
			result.bands = append(result.bands, deadlineBand{cutoff, make([]uint64, words)})
		}
		band := result.bands[index]
		band.mask[adv.index/64] |= 1 << (adv.index % 64)
		rule := riskRule{band.before, severity, adv.exploitedAt(view)}
		if rule.exploited {
			rule.weight *= 10
		}
		result.rules[adv.index] = rule
	}
	return result
}

func (summary *fleetSummary) applyScan(scan *scanMoment) {
	copy(summary.active, scan.active)
	clear(summary.active[len(scan.active):])
	for _, band := range summary.bands {
		if scan.date.before(band.before) {
			for word, mask := range band.mask {
				summary.late[word] |= mask
			}
		}
	}
	for word, mask := range summary.active {
		summary.late[word] &= mask
	}
}

func (summary *fleetSummary) applyEdits(scan *scanMoment, edits []coverageEdit) {
	for index, edit := range edits {
		if index == len(scan.editResults) {
			ver, present := scan.running[edit.adv.packageID]
			scan.editResults = append(scan.editResults, present && covered(edit.spans, ver))
		}
		ordinal := edit.adv.index
		word, bit := ordinal/64, uint64(1)<<(ordinal%64)
		if !scan.editResults[index] {
			summary.active[word] &^= bit
			summary.late[word] &^= bit
		} else {
			summary.active[word] |= bit
			if edit.date.before(summary.rules[ordinal].before) {
				summary.late[word] |= bit
			}
		}
	}
}

func (summary *fleetSummary) include(dep *deployment, fleet *state) {
	clear(summary.late)
	var previous *scanMoment
	for index := range dep.scans {
		scan := &dep.scans[index]
		if summary.date.before(scan.date) {
			break
		}
		if summary.known.before(scan.known) {
			continue
		}
		if previous != nil {
			summary.applyEdits(previous, fleet.coverage[previous.firstEdit:scan.firstEdit])
		}
		summary.applyScan(scan)
		previous = scan
	}
	if previous == nil {
		return
	}
	summary.applyEdits(previous, fleet.coverage[previous.firstEdit:summary.editEnd])
	clear(summary.accepted)
	for id := range dep.acceptances {
		if dep.acceptedUntil(id, summary.date) != "" {
			index := fleet.advisories[id].index
			summary.accepted[index/64] |= 1 << (index % 64)
		}
	}
	criticality := dep.at(summary.readTime).Criticality
	for word, mask := range summary.active {
		summary.count += bits.OnesCount64(mask)
		summary.overdue += bits.OnesCount64(summary.late[word] &^ summary.accepted[word])
		for ; mask != 0; mask &= mask - 1 {
			position := bits.TrailingZeros64(mask)
			rule := summary.rules[word*64+position]
			if rule.exploited {
				summary.exploited++
			}
			bit := uint64(1) << position
			if summary.accepted[word]&bit == 0 {
				weight := rule.weight * criticality
				if summary.late[word]&bit != 0 {
					weight *= 5
				}
				summary.risk += weight
			}
		}
	}
}
