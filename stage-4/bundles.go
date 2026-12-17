package main

import (
	"maps"
	"slices"
	"sort"
)

type target struct {
	pkg packageID
	ver version
}

type schedule struct {
	fleet    *state
	books    map[packageID]*catalog
	paid     map[target]bool
	parents  map[packageID][]packageID
	bounds   map[packageID][]version
	slots    int
	upgrades []upgrade
}

type bundle struct {
	*schedule
	dep      *deployment
	selected map[packageID]version
	trial    []target
}

func (plan *schedule) cost(choice target) int {
	if choice.pkg.Ecosystem != "plain" && plan.paid[choice] {
		return 0
	}
	return 1
}

func (plan *schedule) newer(dep *deployment, pkg packageID, span interval) []version {
	book := plan.books[pkg]
	if book == nil {
		book = plan.fleet.catalog(pkg)
		plan.books[pkg] = book
	}
	start := book.indices[dep.running[pkg]] + 1
	versions := book.versions[start:]
	if span.start != "" {
		first := sort.Search(len(versions), func(index int) bool { return versions[index] >= span.start })
		versions = versions[first:]
	}
	if span.end != "" {
		end := sort.Search(len(versions), func(index int) bool { return versions[index] >= span.end })
		versions = versions[:end]
	}
	return versions
}

func (span interval) contains(ver version) bool {
	return ver >= span.start && ver < span.end
}

func (search *bundle) add(choice target, remaining int, pending []requirement) bool {
	remaining -= search.cost(choice)
	if remaining < 0 || search.fleet.yanked[choice.pkg][choice.ver] {
		return false
	}
	search.selected[choice.pkg] = choice.ver
	search.trial = append(search.trial, choice)
	if search.complete(choice, remaining, pending) {
		return true
	}
	delete(search.selected, choice.pkg)
	search.trial = search.trial[:len(search.trial)-1]
	return false
}

func (search *bundle) complete(choice target, remaining int, pending []requirement) bool {
	var local [4]requirement
	forced := local[:0]
	for _, req := range pending {
		if req.pkg != choice.pkg {
			forced = append(forced, req)
		}
	}
	force := func(needed packageID, constraint interval) {
		for index := range forced {
			if forced[index].pkg == needed {
				span := &forced[index].span
				span.start = max(span.start, constraint.start)
				span.end = min(span.end, constraint.end)
				return
			}
		}
		forced = append(forced, requirement{needed, constraint})
	}
	for _, req := range search.fleet.requirements[choice.pkg][choice.ver] {
		child, moved := search.selected[req.pkg]
		if !moved {
			child = search.dep.running[req.pkg]
		}
		if child == "" {
			return false
		}
		if req.span.contains(child) {
			continue
		}
		if moved {
			return false
		}
		force(req.pkg, req.span)
	}
	for _, parent := range search.parents[choice.pkg] {
		ver, changed := search.selected[parent]
		if !changed {
			ver = search.dep.running[parent]
		}
		for _, req := range search.fleet.requirements[parent][ver] {
			if req.pkg == choice.pkg && !req.span.contains(choice.ver) {
				if changed {
					return false
				}
				force(parent, interval{end: "\xff"})
			}
		}
	}
	if len(forced) == 0 {
		return true
	}
	var next packageID
	var options []version
	minimum := 0
	for _, req := range forced {
		needed := req.pkg
		var viable []version
		cheapest := 1
		versions := search.newer(search.dep, needed, req.span)
		book := search.books[needed]
		for index := 0; index < len(versions); index++ {
			ver := versions[index]
			if !search.compatible(needed, ver) {
				index += book.sameRequirements[book.indices[ver]] - 1
				continue
			}
			if search.fleet.yanked[needed][ver] {
				continue
			}
			price := search.cost(target{needed, ver})
			cheapest = min(cheapest, price)
			if price <= remaining {
				viable = append(viable, ver)
			}
		}
		minimum += cheapest
		if len(viable) == 0 || minimum > remaining {
			return false
		}
		if options == nil || len(viable) < len(options) {
			next, options = needed, viable
		}
	}
	for price := 0; price <= min(1, remaining); price++ {
		var failed version
		for _, ver := range options {
			choice := target{next, ver}
			if search.cost(choice) != price || failed != "" && search.interchangeable(next, failed, ver) {
				continue
			}
			if search.add(choice, remaining, forced) {
				return true
			}
			failed = ver
		}
	}
	return false
}

func (plan *schedule) interchangeable(pkg packageID, lower, upper version) bool {
	requirements := plan.fleet.requirements[pkg]
	if !slices.Equal(requirements[lower], requirements[upper]) {
		return false
	}
	bounds := plan.bounds[pkg]
	first := sort.Search(len(bounds), func(index int) bool { return bounds[index] > lower })
	return first == len(bounds) || bounds[first] > upper
}

func (search *bundle) compatible(pkg packageID, ver version) bool {
	for _, req := range search.fleet.requirements[pkg][ver] {
		if search.dep.running[req.pkg] == "" {
			return false
		}
		if fixed := search.selected[req.pkg]; fixed != "" && !req.span.contains(fixed) {
			return false
		}
	}
	return true
}

func (search *bundle) closeExposure(choice target, date day) bool {
	if search.add(choice, search.slots, nil) {
		return true
	}
	if choice.pkg.Ecosystem != "plain" || search.slots == 0 {
		return false
	}
	for _, ver := range search.newer(search.dep, choice.pkg, interval{}) {
		if ver == choice.ver || search.fleet.yanked[choice.pkg][ver] {
			continue
		}
		for _, adv := range search.fleet.byPackage[choice.pkg] {
			if _, open := search.dep.open[adv.ID]; open && !adv.affects(ver) && search.dep.acceptedUntil(adv.ID, date) == "" {
				if search.add(target{choice.pkg, ver}, search.slots, nil) {
					return true
				}
				break
			}
		}
	}
	return false
}

func (fleet *state) bundles(candidates []group, books map[packageID]*catalog, slots int, date day) []upgrade {
	plan := &schedule{
		fleet: fleet, books: books, paid: map[target]bool{}, slots: slots, upgrades: []upgrade{},
		parents: map[packageID][]packageID{}, bounds: map[packageID][]version{},
	}
	for pkg, versions := range fleet.requirements {
		for _, requirements := range versions {
			for _, req := range requirements {
				plan.bounds[req.pkg] = append(plan.bounds[req.pkg], req.span.start, req.span.end)
				if !slices.Contains(plan.parents[req.pkg], pkg) {
					plan.parents[req.pkg] = append(plan.parents[req.pkg], pkg)
				}
			}
		}
	}
	for pkg, parents := range plan.parents {
		slices.Sort(plan.bounds[pkg])
		sort.Slice(parents, func(left, right int) bool { return parents[left].less(parents[right]) })
	}
	searches := make([]*bundle, len(fleet.ordered))
	for {
		before := len(plan.upgrades)
		for _, candidate := range candidates {
			choice := target{candidate.pkg, candidate.target}
			if plan.cost(choice) > plan.slots {
				continue
			}
			used := books[choice.pkg].used
			var failed *bundle
			for _, position := range candidate.deployments {
				if used[position] {
					continue
				}
				search := searches[position]
				if search == nil {
					search = &bundle{schedule: plan, dep: fleet.deps[fleet.ordered[position]], selected: map[packageID]version{}}
					searches[position] = search
				}
				if failed != nil && maps.Equal(failed.selected, search.selected) && maps.Equal(failed.dep.running, search.dep.running) {
					continue
				}
				if !search.closeExposure(choice, date) {
					failed = search
					continue
				}
				failed = nil
				for _, added := range search.trial {
					books[added.pkg].used[position] = true
					plan.slots -= plan.cost(added)
					if added.pkg.Ecosystem != "plain" {
						plan.paid[added] = true
					}
					plan.upgrades = append(plan.upgrades, upgrade{search.dep.ID, added.pkg, fleet.releases[added.pkg][added.ver]})
				}
				search.trial = search.trial[:0]
			}
		}
		if plan.slots == 0 || len(plan.upgrades) == before {
			return plan.upgrades
		}
	}
}
