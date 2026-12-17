package main

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"testing"
)

func TestSimultaneousClients(test *testing.T) {
	client := setup(test)
	for _, name := range []string{"api", "worker"} {
		client.require(name, "1", edge("lib", "null", `"1.1"`))
		client.require(name, "1.5", edge("absent", "null", "null"))
		client.require(name, "2", edge("lib", `"1.1"`, `"2"`))
	}
	client.require("other", "1", edge("absent", "null", "null"))
	for _, ver := range []string{"1", "1.1", "2"} {
		client.require("lib", ver, "")
	}
	client.check("/advisories", "publisher", "adv", `{"advisory_id":"A","package":"lib","ecosystem":"heron","severity":90,"likelihood":1,"ranges":[{"introduced":null,"fixed":"1.1"}],"day":0}`, 201, "")
	for _, id := range []string{"one", "two"} {
		client.check("/deployments/"+id+"/scans", "inventory", id, `{"day":0,"packages":[{"ecosystem":"heron","package":"other","version":"1"},{"ecosystem":"heron","package":"lib","version":"1.0"},{"ecosystem":"heron","package":"api","version":"1"},{"ecosystem":"heron","package":"worker","version":"1"}]}`, 200, "")
	}
	client.check("/plans", "operator", "small", `{"day":0,"slots":2}`, 201, `{"plan":{"day":0,"slots":2,"upgrades":[]}}`)
	result := client.check("/plans", "operator", "enough", `{"day":7,"slots":3}`, 201, "")
	var response struct{ Plan struct{ Upgrades []upgrade } }
	if json.Unmarshal([]byte(result), &response) != nil || len(response.Plan.Upgrades) != 6 {
		test.Fatal(result)
	}
	for _, change := range response.Plan.Upgrades {
		if change.Version != map[string]string{"lib": "1.1", "worker": "2", "api": "2"}[change.Package] {
			test.Fatal(change)
		}
	}
	client.check("/yanks", "publisher", "block", `{"day":7,"ecosystem":"heron","package":"api","version":"2.0"}`, 200, "")
	client.check("/plans", "operator", "blocked", `{"day":8,"slots":10}`, 201, `{"plan":{"day":8,"slots":10,"upgrades":[]}}`)
	client.check("/_test/import", "", "", client.check("/_test/export", "", "", "", 200, ""), 204, "")
	client.check("/plans", "operator", "enough", `{"day":7,"slots":3}`, 201, result)
}

func TestBundleEnumeration(test *testing.T) {
	random := rand.New(rand.NewSource(8023))
	const size = 4
	type edgeRule struct{ from, ver, to, min, max int }
	for sample := 0; sample < 400; sample++ {
		eco := []string{"plain", "heron"}[sample%2]
		seedBody, _ := decode([]byte(seed))
		fleet, _ := reset(seedBody)
		var rules []edgeRule
		var packages [size]packageID
		var cutoff [size]int
		var yanked [size][3]bool
		for index := range packages {
			packages[index] = packageID{eco, fmt.Sprint(index)}
		}
		versionAt := func(number int) version { return version(fmt.Sprint(number)) }
		for index, pkg := range packages {
			fleet.releases[pkg] = map[version]string{}
			fleet.requirements[pkg] = map[version][]requirement{}
			fleet.yanked[pkg] = map[version]bool{}
			for ver := 0; ver < 3; ver++ {
				key := versionAt(ver)
				fleet.releases[pkg][key] = fmt.Sprint(ver)
				yanked[index][ver] = ver > 0 && random.Intn(7) == 0
				fleet.yanked[pkg][key] = yanked[index][ver]
				for other, child := range packages {
					if other == index || random.Intn(3) != 0 {
						continue
					}
					lower := random.Intn(3)
					upper := lower + 1 + random.Intn(3-lower)
					rules = append(rules, edgeRule{index, ver, other, lower, upper})
					fleet.requirements[pkg][key] = append(fleet.requirements[pkg][key], requirement{child, interval{versionAt(lower), versionAt(upper)}})
				}
			}
			cutoff[index] = random.Intn(4)
			adv := &advisory{ID: pkg.Package, packageID: pkg, Severity: random.Intn(101), spans: []interval{{"", versionAt(cutoff[index])}}}
			fleet.byPackage[pkg] = []*advisory{adv}
			for _, dep := range fleet.deps {
				if dep.running == nil {
					dep.running = map[packageID]version{}
				}
				dep.running[pkg] = "0"
				dep.Packages = append(dep.Packages, installed{pkg, "0", "0"})
				dep.refresh(adv, "0")
			}
		}
		var selected [2][size]int
		slots := random.Intn(7)
		for _, up := range fleet.plan("0", slots) {
			row := 0
			if up.Deployment == "two" {
				row = 1
			}
			index, ver := int(up.Package[0]-'0'), int(up.Version[0]-'0')
			if selected[row][index] != 0 || ver == 0 || yanked[index][ver] {
				test.Fatalf("sample %d: duplicate or rejected target", sample)
			}
			selected[row][index] = ver
		}
		valid := func(rows [2][size]int) bool {
			cost := 0
			for row, versions := range rows {
				for index, ver := range versions {
					if yanked[index][ver] {
						return false
					}
					if ver != 0 && (eco == "plain" || row == 0 || rows[0][index] != ver) {
						cost++
					}
				}
				for _, rule := range rules {
					parent, child := versions[rule.from], versions[rule.to]
					if parent == rule.ver && (parent != 0 || child != 0) && (child < rule.min || child >= rule.max) {
						return false
					}
				}
			}
			return cost <= slots
		}
		if !valid(selected) {
			test.Fatalf("sample %d illegal: %v", sample, selected)
		}
		for row := range selected {
			for candidate := 1; candidate < 81; candidate++ {
				trial, number, closed := selected, candidate, false
				for index, was := range selected[row] {
					ver := number % 3
					number /= 3
					if was == 0 && ver > 0 {
						trial[row][index] = ver
						closed = closed || cutoff[index] > 0 && ver >= cutoff[index]
					}
				}
				if closed && valid(trial) {
					cost := 0
					for dep, versions := range selected {
						for index, ver := range versions {
							if ver != 0 && (eco == "plain" || dep == 0 || selected[0][index] != ver) {
								cost++
							}
						}
					}
					if cost < slots {
						test.Fatalf("sample %d missed bundle: %v -> %v", sample, selected, trial)
					}
				}
			}
		}
	}
}
