package main

import (
	"slices"
	"sort"
)

type upgrade struct {
	Deployment string `json:"deployment_id"`
	packageID
	Version string `json:"version"`
}

type group struct {
	pkg          packageID
	target       version
	deployments  []int
	gain, closed int
}

type releaseRange struct {
	start, end int
}

type impact struct {
	adv   *advisory
	spans []releaseRange
}

type delta struct{ risk, kept int }

type catalog struct {
	versions         []version
	sameRequirements []int
	indices          map[version]int
	affected         []impact
	groups           []group
	changes          []delta
	used             []bool
}

func (fleet *state) catalog(pkg packageID) *catalog {
	book := &catalog{indices: map[version]int{}, used: make([]bool, len(fleet.ordered))}
	for ver := range fleet.releases[pkg] {
		book.versions = append(book.versions, ver)
	}
	sort.Slice(book.versions, func(left, right int) bool { return book.versions[left].less(book.versions[right]) })
	book.changes = make([]delta, len(book.versions)+1)
	for index, ver := range book.versions {
		book.indices[ver] = index
		book.groups = append(book.groups, group{pkg: pkg, target: ver})
	}
	if requirements := fleet.requirements[pkg]; len(requirements) > 0 {
		book.sameRequirements = make([]int, len(book.versions))
		for index := len(book.versions) - 1; index >= 0; index-- {
			book.sameRequirements[index] = 1
			if index+1 < len(book.versions) && slices.Equal(requirements[book.versions[index]], requirements[book.versions[index+1]]) {
				book.sameRequirements[index] += book.sameRequirements[index+1]
			}
		}
	}
	lowerBound := func(bound version) int {
		return sort.Search(len(book.versions), func(index int) bool { return !book.versions[index].less(bound) })
	}
	for _, adv := range fleet.byPackage[pkg] {
		item := impact{adv: adv}
		for _, span := range adv.spans {
			first, end := lowerBound(span.start), lowerBound(span.end)
			if first < end {
				item.spans = append(item.spans, releaseRange{first, end})
			}
		}
		book.affected = append(book.affected, item)
	}
	return book
}

func (fleet *state) score(position int, dep *deployment, pkg packageID, date day, book *catalog) group {
	first := book.indices[dep.running[pkg]] + 1
	if first >= len(book.versions) {
		return group{}
	}
	changes := book.changes
	clear(changes)
	var runningRisk, open int
	for _, item := range book.affected {
		adv := item.adv
		if dep.acceptances != nil && dep.acceptedUntil(adv.ID, date) != "" {
			continue
		}
		weight, kept := adv.weight(), 0
		if current, found := dep.open[adv.ID]; found {
			if current.deadline.before(date) {
				weight *= 5
			}
			runningRisk += weight
			open++
			kept = 1
		}
		for _, span := range item.spans {
			changes[span.start].risk += weight
			changes[span.start].kept += kept
			changes[span.end].risk -= weight
			changes[span.end].kept -= kept
		}
	}
	var best group
	var targetRisk, retained int
	yanked := fleet.yanked[pkg]
	for index, ver := range book.versions {
		targetRisk += changes[index].risk
		retained += changes[index].kept
		if index < first || retained == open || yanked[ver] {
			continue
		}
		gain, closed := (runningRisk-targetRisk)*dep.Criticality, open-retained
		if pkg.Ecosystem != "plain" {
			choice := &book.groups[index]
			if choice.deployments == nil {
				choice.deployments = make([]int, 0, len(fleet.ordered))
			}
			choice.deployments = append(choice.deployments, position)
			choice.gain += gain
			choice.closed += closed
		} else if best.closed == 0 || gain > best.gain || gain == best.gain && closed > best.closed {
			best = group{pkg, ver, []int{position}, gain, closed}
		}
	}
	return best
}

func (fleet *state) plan(date day, slots int) []upgrade {
	upgrades := []upgrade{}
	if slots == 0 {
		return upgrades
	}
	var candidates []group
	weekday := date.weekday()
	books := map[packageID]*catalog{}
	for position, id := range fleet.ordered {
		dep := fleet.deps[id]
		if !slices.Contains(dep.Windows, weekday) || len(dep.open) == 0 || dep.frozen(date) {
			continue
		}
		for pkg := range dep.running {
			if len(fleet.byPackage[pkg]) == 0 {
				continue
			}
			if books[pkg] == nil {
				books[pkg] = fleet.catalog(pkg)
			}
			if best := fleet.score(position, dep, pkg, date, books[pkg]); best.closed > 0 {
				candidates = append(candidates, best)
			}
		}
	}
	for pkg, book := range books {
		if pkg.Ecosystem == "plain" {
			continue
		}
		for _, choice := range book.groups {
			if choice.closed > 0 {
				candidates = append(candidates, choice)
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
		if one.deployments[0] != two.deployments[0] {
			return one.deployments[0] < two.deployments[0]
		}
		if one.pkg != two.pkg {
			return one.pkg.less(two.pkg)
		}
		return one.target < two.target
	})
	if fleet.generation >= 3 && len(fleet.requirements) != 0 {
		return fleet.bundles(candidates, books, slots, date)
	}
	for _, choice := range candidates {
		before := len(upgrades)
		used := books[choice.pkg].used
		target := fleet.releases[choice.pkg][choice.target]
		for _, position := range choice.deployments {
			if used[position] {
				continue
			}
			used[position] = true
			upgrades = append(upgrades, upgrade{fleet.ordered[position], fleet.record(choice.pkg), target})
		}
		if len(upgrades) > before {
			slots--
		}
		if slots == 0 {
			break
		}
	}
	return upgrades
}
