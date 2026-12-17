package main

import (
	"slices"
	"sort"
)

type upgrade struct {
	Deployment   string `json:"deployment_id"`
	Package      string `json:"package"`
	Version      string `json:"version"`
	gain, closed int
}

type releaseRange struct {
	start, end int
}

type catalog struct {
	versions []version
	indices  map[version]int
	affected map[*advisory][]releaseRange
}

func (fleet *state) catalog(pkg string) *catalog {
	book := &catalog{indices: map[version]int{}, affected: map[*advisory][]releaseRange{}}
	for ver := range fleet.releases[pkg] {
		book.versions = append(book.versions, ver)
	}
	sort.Slice(book.versions, func(left, right int) bool { return book.versions[left].less(book.versions[right]) })
	for index, ver := range book.versions {
		book.indices[ver] = index
	}
	lowerBound := func(bound version) int {
		return sort.Search(len(book.versions), func(index int) bool { return !book.versions[index].less(bound) })
	}
	for _, adv := range fleet.byPackage[pkg] {
		book.affected[adv] = nil
		for _, span := range adv.spans {
			first, end := lowerBound(span.start), lowerBound(span.end)
			if first < end {
				book.affected[adv] = append(book.affected[adv], releaseRange{first, end})
			}
		}
	}
	return book
}

func (fleet *state) best(dep *deployment, pkg string, date day, book *catalog) upgrade {
	first := book.indices[dep.running[pkg]] + 1
	if first >= len(book.versions) {
		return upgrade{}
	}
	type delta struct{ risk, kept int }
	changes := make([]delta, len(book.versions)+1)
	var runningRisk, open int
	for adv, spans := range book.affected {
		weight, kept := adv.weight(), 0
		if current, found := dep.open[adv.ID]; found {
			if current.deadline.before(date) {
				weight *= 5
			}
			runningRisk += weight
			open++
			kept = 1
		}
		for _, span := range spans {
			changes[span.start].risk += weight
			changes[span.start].kept += kept
			changes[span.end].risk -= weight
			changes[span.end].kept -= kept
		}
	}
	var best upgrade
	var targetRisk, retained int
	for index, ver := range book.versions {
		targetRisk += changes[index].risk
		retained += changes[index].kept
		if index < first || retained == open {
			continue
		}
		gain, closed := (runningRisk-targetRisk)*dep.Criticality, open-retained
		if best.closed == 0 || gain > best.gain || gain == best.gain && closed > best.closed {
			best = upgrade{dep.ID, pkg, fleet.releases[pkg][ver], gain, closed}
		}
	}
	return best
}

func (fleet *state) plan(date day, slots int) []upgrade {
	candidates := []upgrade{}
	if slots == 0 {
		return candidates
	}
	weekday := date.weekday()
	books := map[string]*catalog{}
	for _, dep := range fleet.deps {
		if !slices.Contains(dep.Windows, weekday) || len(dep.open) == 0 {
			continue
		}
		for pkg := range dep.running {
			if len(fleet.byPackage[pkg]) == 0 {
				continue
			}
			if books[pkg] == nil {
				books[pkg] = fleet.catalog(pkg)
			}
			if best := fleet.best(dep, pkg, date, books[pkg]); best.closed > 0 {
				candidates = append(candidates, best)
			}
		}
	}
	sort.Slice(candidates, func(left, right int) bool {
		one, two := candidates[left], candidates[right]
		if one.gain != two.gain {
			return one.gain > two.gain
		}
		if one.closed != two.closed {
			return one.closed > two.closed
		}
		if one.Deployment != two.Deployment {
			return one.Deployment < two.Deployment
		}
		return one.Package < two.Package
	})
	return candidates[:min(slots, len(candidates))]
}
