package main

import (
	"net/url"
	"slices"
	"sort"
	"strings"
)

type revision struct {
	date day
	inventory
}

func (dep *deployment) save(date day) {
	last := len(dep.history) - 1
	if last >= 0 && dep.history[last].date == date {
		dep.history[last].inventory = dep.inventory
		return
	}
	dep.history = append(dep.history, revision{date, dep.inventory})
}

type moment struct {
	date     day
	sequence int
}

func (when moment) precedes(other moment) bool {
	return when.date.before(other.date) || when.date == other.date && when.sequence < other.sequence
}

type scanMoment struct {
	moment
	known, prefixKnown day
	packages           []installed
	running            map[packageID]version
}

type advisoryEdit struct {
	moment
	spans    []interval
	severity int
	coverage int
}

type coverageStep struct {
	pkg      packageID
	previous int
	date     day
	spans    [10]interval
}

func (fleet *state) recordEdit(adv *advisory, date day) {
	sequence := len(fleet.retries)
	var previous advisoryEdit
	if len(adv.edits) != 0 {
		previous = adv.edits[len(adv.edits)-1]
	}
	coverage := previous.coverage
	if !slices.Equal(previous.spans, adv.spans) {
		step := coverageStep{pkg: adv.packageID, previous: coverage, date: date}
		copy(step.spans[:], adv.spans)
		if fleet.coverageBatch == nil {
			fleet.coverageBatch = make(map[coverageStep]int)
		}
		if fleet.coverageBatch[step] == 0 {
			fleet.coverageBatch[step] = sequence + 1
		}
		coverage = fleet.coverageBatch[step]
	}
	adv.edits = append(adv.edits, advisoryEdit{moment{date, sequence}, adv.spans, adv.Severity, coverage})
}

type summaryGroup struct {
	representative           string
	count, exploited, weight int
}

func (fleet *state) summaryGroups(view readTime) []summaryGroup {
	type key struct {
		coverage int
		delay    int64
	}
	indices := make(map[key]int)
	var groups []summaryGroup
	for _, adv := range fleet.advisories {
		if view.date.before(adv.Published) || adv.withdrawn != "" && !view.date.before(adv.withdrawn) {
			continue
		}
		edit := adv.editAt(view.date)
		weight := edit.severity
		class := key{edit.coverage, fixDelay(weight)}
		index, ok := indices[class]
		if !ok {
			index = len(groups)
			indices[class] = index
			groups = append(groups, summaryGroup{representative: adv.ID})
		}
		group := &groups[index]
		group.count++
		if adv.exploitedAt(view) {
			group.exploited++
			weight *= 10
		}
		group.weight += weight
	}
	return groups
}

func (adv *advisory) editAt(date day) *advisoryEdit {
	end := len(adv.edits)
	if date.before(adv.edits[end-1].date) {
		end = sort.Search(end, func(index int) bool { return date.before(adv.edits[index].date) })
	}
	return &adv.edits[end-1]
}

func (dep *deployment) scanEnd(date day) int {
	return sort.Search(len(dep.scans), func(index int) bool { return date.before(dep.scans[index].date) })
}

func (dep *deployment) at(view readTime) inventory {
	end := sort.Search(len(dep.history), func(index int) bool { return view.date.before(dep.history[index].date) })
	result := dep.history[end-1].inventory
	for index := dep.scanEnd(view.date) - 1; index >= 0; index-- {
		scan := &dep.scans[index]
		if !view.known.before(scan.known) {
			result.Packages, result.LastScan = scan.packages, scan.date
			return result
		}
	}
	result.Packages, result.LastScan = []installed{}, ""
	return result
}

func (dep *deployment) acceptedUntil(id string, date day) day {
	periods := dep.acceptances[id]
	end := len(periods)
	if end > 0 && date.before(periods[end-1].from) {
		end = sort.Search(end, func(index int) bool { return date.before(periods[index].from) })
	}
	if end > 0 && !periods[end-1].until.before(date) {
		return periods[end-1].until
	}
	return ""
}

type lifecycle struct {
	adv     *advisory
	changes []*transition
}

type transition struct {
	date, deadline day
	severity       int
}

func (life *lifecycle) opened(date day) *transition {
	end := len(life.changes)
	if end > 0 && date.before(life.changes[end-1].date) {
		end = sort.Search(end, func(index int) bool { return date.before(life.changes[index].date) })
	}
	if end%2 == 0 {
		return nil
	}
	return life.changes[end-1]
}

func (adv *advisory) exploitedAt(view readTime) bool {
	return adv.Exploited != "" && !view.date.before(adv.Exploited) && !view.known.before(adv.flagged)
}

type readTime struct{ date, known day }

func queryDay(query url.Values, field string) day {
	value := query.Get(field)
	if len(query[field]) != 1 || value == "" || strings.Trim(value, "0123456789") != "" {
		return ""
	}
	date := day(strings.TrimLeft(value, "0"))
	if date == "" {
		date = "0"
	}
	return date
}

func (fleet *state) readTime(query url.Values, allowKnown bool) (readTime, bool) {
	view := readTime{fleet.today, fleet.today}
	if query.Has("as_of") {
		view.date = queryDay(query, "as_of")
		if view.date.before(fleet.floor) || fleet.today.before(view.date) {
			return view, false
		}
	}
	if query.Has("known") {
		view.known = queryDay(query, "known")
		if !allowKnown || !query.Has("as_of") || view.known.before(view.date) || view.known.before(fleet.knownFloor) || fleet.today.before(view.known) {
			return view, false
		}
	}
	return view, true
}

type timeline struct {
	readTime
	scans []scanMoment
	start int
}

func (dep *deployment) timeline(view readTime) timeline {
	end := dep.scanEnd(view.date)
	start := end
	if end > 0 && view.known.before(dep.scans[end-1].prefixKnown) {
		start = sort.Search(end, func(index int) bool { return view.known.before(dep.scans[index].prefixKnown) })
	}
	return timeline{view, dep.scans[:end], start}
}

func (dep *deployment) repair(adv *advisory, index int) {
	life := dep.lifecycle(adv)
	view := timeline{scans: dep.scans, start: index}
	opened := view.merge(life, true)
	if opened == nil {
		delete(dep.open, adv.ID)
	} else {
		dep.open[adv.ID] = exposure{adv, opened.date, adv.transition(opened.date, adv.Severity).deadline}
	}
}

func (view timeline) merge(life *lifecycle, write bool) *transition {
	adv := life.adv
	first := view.scans[view.start].date
	scanIndex := sort.Search(view.start, func(index int) bool { return !view.scans[index].date.before(first) })
	editIndex := sort.Search(len(adv.edits), func(index int) bool { return !adv.edits[index].date.before(first) })
	keep := sort.Search(len(life.changes), func(index int) bool { return !life.changes[index].date.before(first) })
	var opened *transition
	if keep%2 != 0 {
		opened = life.changes[keep-1]
	}
	if write {
		life.changes = life.changes[:keep]
	}
	var current version
	var edit advisoryEdit
	if scanIndex > 0 {
		current = view.scans[scanIndex-1].running[adv.packageID]
	}
	if editIndex > 0 {
		edit = adv.edits[editIndex-1]
	}
	for scanIndex < len(view.scans) || editIndex < len(adv.edits) {
		var date day
		if editIndex == len(adv.edits) || scanIndex < len(view.scans) && view.scans[scanIndex].precedes(adv.edits[editIndex].moment) {
			scan := &view.scans[scanIndex]
			scanIndex++
			if !write && view.known.before(scan.known) {
				continue
			}
			date, current = scan.date, scan.running[adv.packageID]
		} else {
			edit = adv.edits[editIndex]
			editIndex++
			date = edit.date
			if !write && view.date.before(date) {
				break
			}
		}
		active := current != "" && covered(edit.spans, current)
		if active == (opened != nil) {
			continue
		}
		stamp := adv.transition(date, edit.severity)
		if write {
			life.changes = append(life.changes, stamp)
		}
		if active {
			opened = stamp
		} else {
			opened = nil
		}
	}
	return opened
}

func (view timeline) exposure(life *lifecycle) *transition {
	var opened *transition
	if view.start < len(view.scans) {
		opened = view.merge(life, false)
	} else {
		opened = life.opened(view.date)
	}
	if opened != nil {
		severity := life.adv.editAt(view.date).severity
		if opened.severity != severity {
			return life.adv.transition(opened.date, severity)
		}
	}
	return opened
}

type origin struct {
	version  string
	via      []string
	required bool
	children []*origin
}

func (fleet *state) origins(view inventory) map[packageID]*origin {
	nodes := make(map[packageID]*origin, len(view.Packages))
	for _, entry := range view.Packages {
		nodes[entry.packageID] = &origin{version: entry.Version, via: []string{}}
	}
	for _, entry := range view.Packages {
		parent := nodes[entry.packageID]
		for _, req := range fleet.requirements[entry.packageID][entry.key] {
			if child := nodes[req.pkg]; child != nil {
				child.required = true
				parent.children = append(parent.children, child)
			}
		}
	}
	for _, entry := range view.Packages {
		root := nodes[entry.packageID]
		if root.required {
			continue
		}
		stack := []*origin{root}
		for len(stack) > 0 {
			node := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if len(node.via) > 0 && node.via[len(node.via)-1] == entry.Package {
				continue
			}
			node.via = append(node.via, entry.Package)
			stack = append(stack, node.children...)
		}
	}
	return nodes
}
