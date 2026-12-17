package main

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"strings"
	"testing"
)

func TestBranchingChain(test *testing.T) {
	client := setup(test)
	var inventory []string
	for index := 0; index < 9; index++ {
		name := fmt.Sprintf("p%d", index)
		client.require(name, "1", "")
		inventory = append(inventory, fmt.Sprintf(`{"ecosystem":"heron","package":%q,"version":"1"}`, name))
		if index < 8 {
			for number := 2; number <= 7; number++ {
				client.require(name, fmt.Sprint(number), edge(fmt.Sprintf("p%d", index+1), `"2"`, "null"))
			}
		}
	}
	client.check("/deployments/one/scans", "inventory", "scan", `{"day":0,"packages":[`+strings.Join(inventory, ",")+`]}`, 200, "")
	client.check("/advisories", "publisher", "adv", `{"advisory_id":"A","package":"p0","ecosystem":"heron","severity":91,"likelihood":400,"ranges":[{"introduced":null,"fixed":"2"}],"day":0}`, 201, "")
	client.check("/plans", "operator", "blocked", `{"day":0,"slots":9}`, 201, `{"plan":{"day":0,"slots":9,"upgrades":[]}}`)
	client.require("p8", "2", "")
	client.check("/plans", "operator", "short", `{"day":1,"slots":8}`, 201, `{"plan":{"day":1,"slots":8,"upgrades":[]}}`)
	result := client.check("/plans", "operator", "fits", `{"day":7,"slots":9}`, 201, "")
	var response struct{ Plan struct{ Upgrades []upgrade } }
	if json.Unmarshal([]byte(result), &response) != nil || len(response.Plan.Upgrades) != 9 {
		test.Fatal(result)
	}
	for index, change := range response.Plan.Upgrades {
		if change.Package != fmt.Sprintf("p%d", index) || change.Version != "2" {
			test.Fatal(change)
		}
	}
}

func TestHelperDistinctions(test *testing.T) {
	client := setup(test)
	client.require("app", "1", "")
	client.require("app", "2", edge("lib", `"2"`, "null"))
	client.require("lib", "1", "")
	client.require("lib", "2", "")
	client.require("lib", "3", "")
	client.require("guard", "1", edge("lib", `"3"`, "null"))
	client.check("/advisories", "publisher", "adv", `{"advisory_id":"A","package":"app","ecosystem":"heron","severity":91,"likelihood":400,"ranges":[{"introduced":null,"fixed":"2"}],"day":0}`, 201, "")
	client.check("/deployments/one/scans", "inventory", "one", `{"day":0,"packages":[{"ecosystem":"heron","package":"app","version":"1"}]}`, 200, "")
	client.check("/deployments/two/scans", "inventory", "two", `{"day":0,"packages":[{"ecosystem":"heron","package":"app","version":"1.0"},{"ecosystem":"heron","package":"lib","version":"1"},{"ecosystem":"heron","package":"guard","version":"1"}]}`, 200, "")
	client.check("/plans", "operator", "fits", `{"day":0,"slots":2}`, 201, `{"plan":{"day":0,"slots":2,"upgrades":[{"deployment_id":"two","ecosystem":"heron","package":"app","version":"2"},{"deployment_id":"two","ecosystem":"heron","package":"lib","version":"3"}]}}`)
}

func TestSharedChainBudget(test *testing.T) {
	seedBody, _ := decode([]byte(seed))
	fleet, _ := reset(seedBody)
	fleet.ordered = nil
	for position := 0; position < 300; position++ {
		id := fmt.Sprintf("d%03d", position)
		dep := &deployment{inventory: inventory{ID: id, Criticality: 5, Windows: []int{0, 1}}, running: map[packageID]version{}, open: map[string]exposure{}, lives: map[string]*lifecycle{}}
		fleet.ordered = append(fleet.ordered, id)
		fleet.deps[id] = dep
	}
	for index := 0; index < 30; index++ {
		pkg := packageID{"wren", fmt.Sprintf("p%02d", index)}
		fleet.releases[pkg] = map[version]string{}
		fleet.requirements[pkg] = map[version][]requirement{}
		for number := 0; number < 30; number++ {
			key := version(fmt.Sprintf("%02d", number))
			fleet.releases[pkg][key] = fmt.Sprintf("1.0.%d", number)
			if index < 29 {
				span := interval{"", "29"}
				if number == 29 {
					span = interval{"29", "\xff"}
				}
				child := packageID{"wren", fmt.Sprintf("p%02d", index+1)}
				fleet.requirements[pkg][key] = []requirement{{child, span}}
			}
		}
		adv := &advisory{ID: pkg.Package, packageID: pkg, Severity: 100, spans: []interval{{"", "29"}}}
		fleet.byPackage[pkg] = []*advisory{adv}
		for position, id := range fleet.ordered {
			dep := fleet.deps[id]
			start := 0
			if index == 0 {
				start = position % 29
			} else if index == 1 {
				start = position / 29
			}
			dep.running[pkg] = version(fmt.Sprintf("%02d", start))
			dep.refresh(adv, "0")
		}
	}
	if got := fleet.plan("0", 29); len(got) != 0 {
		test.Fatal("partial dependency chain", len(got))
	}
	if got := fleet.plan("1", 30); len(got) != 9000 {
		test.Fatal("shared chain upgrades", len(got))
	}
}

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
