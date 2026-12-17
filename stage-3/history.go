package main

import (
	"net/url"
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

func (dep *deployment) at(date day) inventory {
	end := sort.Search(len(dep.history), func(index int) bool { return date.before(dep.history[index].date) })
	return dep.history[end-1].inventory
}

type lifecycle struct {
	adv     *advisory
	changes []*transition
}

type transition struct{ date, deadline day }

func (life *lifecycle) opened(date day) *transition {
	end := len(life.changes)
	if date.before(life.changes[end-1].date) {
		end = sort.Search(end, func(index int) bool { return date.before(life.changes[index].date) })
	}
	if end%2 == 0 {
		return nil
	}
	return life.changes[end-1]
}

func (adv *advisory) exploitedAt(date day) bool {
	return adv.Exploited != "" && !date.before(adv.Exploited)
}

func (fleet *state) asOf(query url.Values) day {
	if !query.Has("as_of") {
		return fleet.today
	}
	value := query.Get("as_of")
	if len(query["as_of"]) != 1 || value == "" || strings.Trim(value, "0123456789") != "" {
		return ""
	}
	date := day(strings.TrimLeft(value, "0"))
	if date == "" {
		date = "0"
	}
	if date.before(fleet.floor) || fleet.today.before(date) {
		return ""
	}
	return date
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
