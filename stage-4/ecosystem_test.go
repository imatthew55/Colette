package main

import (
	"fmt"
	"strings"
	"testing"
)

func TestVersionKeys(test *testing.T) {
	cases := []struct {
		ecosystem               string
		ordered, equal, invalid []string
	}{
		{"plain", []string{"0.0.0", "1.9.9", "1.10.0", "999999999.0.0"}, nil, []string{"0.0.00", "1.0.0+build", "1.0.0-rc"}},
		{"wren", []string{"0.0.0-0", "1.0.0--", "1.0.0-A", "1.0.0-a", "1.0.0-a.a", "1.0.0-a.2", "1.0.0-a.10", "1.0.0-aa", "1.0.0-0", "1.0.0-999999999", "1.0.0", "2.0.0-a"}, []string{"1.2.3-rc.2", "1.2.3-rc.2+0000", "1.2.3-rc.2+a-b.1234567890"}, []string{"1.0.0-01", "1.0.0-1234567890", "1.0.0-a..b", "1.2.3-", "1.2.3+", "1.2.3-x_1", "1.2.3+" + strings.Repeat("a", 59)}},
		{"heron", []string{"0.dev3", "0a1", "0b2", "0rc2", "0rc10", "0", "0.post1", "0.0.0.0.1.dev0", "999999999", "1!0"}, []string{"2", "0!2.0", "2.0.0.0.0"}, []string{"0!02", "1.0.0.0.0.0", "1a", "1.post01", "1.dev1a0", "1!", "0!1rc1.post0"}},
		{"crane", []string{"0~~", "0~", "0-~", "0", "0-1", "0-A", "0A", "0a", "0a1", "0a2", "0a10", "0.", "0+", "1", "1:0"}, []string{"01.00a", "0:1.0a000-0", "1.0a0-000000000"}, []string{"a", "0-", "1.1-1-2", "1.1_0", "1-0000000000", "01:1", "1:1:1", "1234567890"}},
	}
	for _, spec := range cases {
		var last version
		for _, raw := range spec.ordered {
			parsed, valid := parseVersion(spec.ecosystem, raw)
			if !valid || parsed <= last {
				test.Errorf("%s: order failed at %q", spec.ecosystem, raw)
			}
			last = parsed
		}
		var reference version
		for index, raw := range spec.equal {
			parsed, valid := parseVersion(spec.ecosystem, raw)
			if !valid || index > 0 && parsed != reference {
				test.Errorf("%s: not equal: %q", spec.ecosystem, raw)
			}
			reference = parsed
		}
		for _, raw := range spec.invalid {
			if _, valid := parseVersion(spec.ecosystem, raw); valid {
				test.Errorf("%s: accepted %q", spec.ecosystem, raw)
			}
		}
	}
	if _, valid := parseVersion("wren", "1.2.3+"+strings.Repeat("a", 58)); !valid {
		test.Fatal("rejected 64-byte version")
	}
}

func (client *fixture) ecoRelease(eco, ver string) {
	client.test.Helper()
	body := fmt.Sprintf(`{"package":"lib","ecosystem":%q,"version":%q,"day":0}`, eco, ver)
	client.check("/releases", "publisher", eco+ver, body, 201, `{"release":{"requires":[],`+body[1:]+`}`)
}

func TestEcosystemIsolationAndSpelling(test *testing.T) {
	client := setup(test)
	client.ecoRelease("wren", "1.0.0+first")
	client.ecoRelease("crane", "0:01.0")
	client.ecoRelease("heron", "1")
	client.release("lib", "1.0.0")
	client.check("/releases", "publisher", "dup", `{"package":"lib","ecosystem":"heron","version":"0!1.0","day":0}`, 409, "already_released")
	client.check("/releases", "publisher", "other", `{"package":"lib","ecosystem":null,"version":"1.0.0","day":0}`, 422, "validation_failed")
	client.check("/deployments/one/scans", "inventory", "dup", `{"packages":[{"package":"lib","version":"1.0.0"},{"ecosystem":"plain","package":"lib","version":"1.0.0"}],"day":0}`, 422, "validation_failed")
	packages := `[{"ecosystem":"wren","package":"lib","version":"1.0.0+last"},{"ecosystem":"crane","package":"lib","version":"1.00-0"},{"package":"lib","version":"1.0.0"},{"ecosystem":"heron","package":"lib","version":"0!1.0"}]`
	client.check("/deployments/one/scans", "inventory", "scan", `{"packages":`+packages+`,"day":0}`, 200, `{"deployment":{"deployment_id":"one","team_id":"north","criticality":3,"windows":[0,1],"last_scan_day":0,"packages":[{"ecosystem":"crane","package":"lib","version":"1.00-0"},{"ecosystem":"heron","package":"lib","version":"0!1.0"},{"ecosystem":"plain","package":"lib","version":"1.0.0"},{"ecosystem":"wren","package":"lib","version":"1.0.0+last"}]}}`)
	const publication = `{"ecosystem":"wren","package":"lib","advisory_id":"A","severity":90,"likelihood":1,"ranges":[{"introduced":"1.0.0+diff","fixed":"1.0.1-rc"}],"day":0}`
	client.check("/advisories", "publisher", "bad", strings.Replace(publication, "1.0.1-rc", "1.0.0", 1), 422, "validation_failed")
	client.check("/advisories", "publisher", "publish", publication, 201, "")
	client.check("/exposures?ecosystem=wren", "operator", "", "", 200, `{"has_more":false,"exposures":[{"deployment_id":"one","advisory_id":"A","ecosystem":"wren","package":"lib","version":"1.0.0+last","via":["lib"],"accepted_until":null,"opened_day":0,"fix_by":7,"exploited":false,"overdue":false}]}`)
	client.check("/exposures?ecosystem=heron", "operator", "", "", 200, `{"has_more":false,"exposures":[]}`)
	client.check("/exposures?ecosystem=other", "operator", "", "", 422, "validation_failed")
}

func TestSharedSlotsYanksAndFreezes(test *testing.T) {
	client := setup(test)
	for _, ver := range []string{"1.0", "2.0", "3"} {
		client.ecoRelease("heron", ver)
	}
	client.check("/advisories", "publisher", "publish", `{"ecosystem":"heron","package":"lib","advisory_id":"A","severity":99,"likelihood":800,"ranges":[{"introduced":null,"fixed":"2"}],"day":0}`, 201, "")
	for _, id := range []string{"one", "two"} {
		client.check("/deployments/"+id+"/scans", "inventory", id, `{"packages":[{"ecosystem":"heron","package":"lib","version":"1"}],"day":0}`, 200, "")
	}
	const yank = `{"ecosystem":"heron","package":"lib","version":"2.0.0","day":0}`
	client.check("/yanks", "publisher", "unknown", strings.Replace(yank, "2.0.0", "4", 1), 409, "unknown_release")
	client.check("/yanks", "publisher", "yank", yank, 200, `{"yank":{"ecosystem":"heron","package":"lib","version":"2.0","day":0}}`)
	client.check("/yanks", "publisher", "again", yank, 409, "already_yanked")
	const freezeBody = `{"deployment_id":"one","from":1,"until":7,"day":0}`
	client.check("/freezes", "inventory", "block", freezeBody, 403, "forbidden")
	client.check("/freezes", "south-reader", "block", freezeBody, 404, "not_found")
	client.check("/freezes", "north-reader", "block", freezeBody, 201, `{"freeze":`+freezeBody+`}`)
	client.check("/freezes", "operator", "block", strings.Replace(freezeBody, `"until":7`, `"until":0`, 1), 422, "validation_failed")
	shared := `{"plan":{"day":0,"slots":1,"upgrades":[{"deployment_id":"one","ecosystem":"heron","package":"lib","version":"3"},{"deployment_id":"two","ecosystem":"heron","package":"lib","version":"3"}]}}`
	client.check("/plans", "operator", "plan", `{"day":0,"slots":1}`, 201, shared)
	client.check("/tokens", "operator", "rotate", `{"team_id":"north","token":"new-reader","day":0}`, 200, "")
	exported := client.check("/_test/export", "", "", "", 200, "")
	client.check("/_test/import", "", "", exported, 204, "")
	client.check("/freezes", "new-reader", "block", freezeBody, 201, `{"freeze":`+freezeBody+`}`)
	client.check("/freezes", "south-reader", "block", freezeBody, 404, "not_found")
	client.check("/plans", "operator", "start", `{"day":1,"slots":1}`, 201, `{"plan":{"day":1,"slots":1,"upgrades":[]}}`)
	client.check("/plans", "operator", "end", `{"day":7,"slots":1}`, 201, `{"plan":{"day":7,"slots":1,"upgrades":[{"deployment_id":"two","ecosystem":"heron","package":"lib","version":"3"}]}}`)
	client.check("/plans", "operator", "next", `{"day":8,"slots":1}`, 201, `{"plan":{"day":8,"slots":1,"upgrades":[{"deployment_id":"one","ecosystem":"heron","package":"lib","version":"3"}]}}`)
	client.check("/deployments/one/scans", "inventory", "still", `{"packages":[{"ecosystem":"heron","package":"lib","version":"2"}],"day":8}`, 200, "")
}

func TestLegacyJournalBoundary(test *testing.T) {
	client := setup(test)
	initial, _ := decode([]byte(seed))
	history := event{Path: "/_test/reset", Body: initial}.line()
	for _, request := range []struct{ path, key, body string }{
		{"/releases", "v1", `{"day":0,"package":"lib","version":"1.9.0"}`},
		{"/releases", "v2", `{"day":0,"package":"lib","version":"1.11.0"}`},
		{"/advisories", "adv", `{"advisory_id":"A","package":"lib","ranges":` + affected + `,"severity":90,"likelihood":1,"day":0}`},
		{"/deployments/one/scans", "scan", scan},
		{"/plans", "plan", `{"day":0,"slots":1}`},
	} {
		body, _ := decode([]byte(request.body))
		history = append(history, event{Path: request.path, Key: request.key, Body: body}.line()...)
	}
	client.api.store.replace(history)
	legacy := strings.Replace(client.check("/_test/export", "", "", "", 200, ""), format, "exposure-1", 1)
	client.check("/_test/import", "", "", legacy, 204, "")
	client.check("/plans", "operator", "plan", `{"day":0,"slots":1}`, 201, `{"plan":{"day":0,"slots":1,"upgrades":[{"deployment_id":"one","package":"lib","version":"1.11.0"}]}}`)
	client.check("/plans", "operator", "fresh", `{"day":0,"slots":1}`, 409, "already_planned")
	client.check("/plans", "operator", "next", `{"day":1,"slots":1}`, 201, `{"plan":{"day":1,"slots":1,"upgrades":[{"deployment_id":"one","ecosystem":"plain","package":"lib","version":"1.11.0"}]}}`)
	snapshot := client.check("/_test/export", "", "", "", 200, "")
	client.check("/_test/import", "", "", snapshot, 204, "")
	const oldDeployment = `{"deployment":{"deployment_id":"one","team_id":"north","criticality":3,"windows":[0,1],"last_scan_day":0,"packages":[{"package":"lib","version":"1.9.0"}]}}`
	client.check("/deployments/one/scans", "inventory", "scan", scan, 200, oldDeployment)
	client.check("/deployments/one", "operator", "", "", 200, strings.Replace(oldDeployment, `"package":`, `"ecosystem":"plain","package":`, 1))
}
