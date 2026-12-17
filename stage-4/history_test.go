package main

import (
	"fmt"
	"strings"
	"testing"
)

func (client *fixture) require(pkg, ver, requires string) {
	client.test.Helper()
	body := fmt.Sprintf(`{"ecosystem":"heron","package":%q,"version":%q,"day":0,"requires":[%s]}`, pkg, ver, requires)
	client.check("/releases", "publisher", pkg+ver, body, 201, `{"release":`+body+`}`)
}

func edge(pkg, lower, upper string) string {
	return fmt.Sprintf(`{"package":%q,"range":{"introduced":%s,"fixed":%s}}`, pkg, lower, upper)
}

func TestRequirementsAndHistory(test *testing.T) {
	client := setup(test)
	lib := edge("lib", `"2"`, "null")
	for index, bad := range []string{`null`, `{}`, `[null]`, `[` + edge("app", "null", "null") + `]`, `[` + lib + `,` + lib + `]`, `[` + edge("lib", `"2.0"`, `"2"`) + `]`, `[` + edge("lib", `"1.0.0+build"`, "null") + `]`, `[{"package":"lib","ecosystem":"heron","range":{"introduced":null,"fixed":null}}]`} {
		client.check("/releases", "publisher", fmt.Sprint(index), `{"ecosystem":"heron","day":0,"package":"app","version":"1","requires":`+bad+`}`, 422, "validation_failed")
	}
	client.require("app", "1", lib+","+edge("aux", "null", "null"))
	client.require("worker", "1", lib)
	client.require("aux", "1", lib)
	client.require("lib", "1", edge("aux", "null", "null"))
	client.check("/advisories", "publisher", "adv", `{"advisory_id":"A","package":"lib","ecosystem":"heron","severity":90,"likelihood":1,"ranges":[{"introduced":null,"fixed":null}],"day":1}`, 201, "")
	client.check("/deployments/one?as_of=0", "north-reader", "", "", 200, `{"deployment":{"deployment_id":"one","team_id":"north","criticality":3,"windows":[0,1],"last_scan_day":null,"packages":[]}}`)
	const cycle = `{"ecosystem":"heron","package":"lib","version":"1.0"},{"ecosystem":"heron","package":"aux","version":"1"}`
	const full = cycle + `,{"ecosystem":"heron","package":"worker","version":"1"},{"ecosystem":"heron","package":"app","version":"1"}`
	scanAt := func(key string, date int, packages string) {
		client.check("/deployments/one/scans", "inventory", key, fmt.Sprintf(`{"day":%d,"packages":[%s]}`, date, packages), 200, "")
	}
	scanAt("first", 2, full)
	client.check("/summary", "operator", "", "", 200, `{"day":2,"risk":270,"open_exposures":1,"overdue":0,"exploited_open":0}`)
	client.check("/deployments/one/changes", "operator", "change", `{"day":2,"criticality":5,"windows":[3]}`, 200, "")
	client.check("/summary?as_of=2", "operator", "", "", 200, `{"day":2,"risk":450,"open_exposures":1,"overdue":0,"exploited_open":0}`)
	scanAt("cycle", 5, strings.Replace(cycle, `"1.0"`, `"0!1"`, 1))
	client.check("/advisories/A/exploited", "publisher", "flag", `{"day":7}`, 200, "")
	client.check("/deployments/one/changes", "operator", "later", `{"day":10,"criticality":2}`, 200, "")
	scanAt("gone", 11, "")
	scanAt("back", 11, full)
	scanAt("closed", 12, "")
	data := client.check("/_test/export", "", "", "", 200, "")
	client.check("/_test/import", "", "", data, 204, "")
	for _, row := range []struct{ date, risk, overdue, exploited int }{{4, 450, 0, 0}, {6, 450, 0, 0}, {7, 4500, 0, 1}, {9, 4500, 0, 1}, {10, 9000, 1, 1}, {11, 1800, 0, 1}} {
		client.check(fmt.Sprintf("/summary?as_of=%d", row.date), "operator", "", "", 200, fmt.Sprintf(`{"day":%d,"risk":%d,"open_exposures":1,"overdue":%d,"exploited_open":%d}`, row.date, row.risk, row.overdue, row.exploited))
	}
	for _, row := range []struct {
		date, opened int
		ver, via     string
	}{{4, 2, "1.0", `["app","worker"]`}, {6, 2, "0!1", `[]`}, {11, 11, "1.0", `["app","worker"]`}} {
		client.check(fmt.Sprintf("/exposures?limit=1&ecosystem=heron&as_of=%d", row.date), "north-reader", "", "", 200, fmt.Sprintf(`{"exposures":[{"deployment_id":"one","advisory_id":"A","ecosystem":"heron","package":"lib","version":%q,"via":%s,"accepted_until":null,"opened_day":%d,"fix_by":%d,"exploited":%t,"overdue":false}],"has_more":false}`, row.ver, row.via, row.opened, row.opened+7, row.date >= 7))
	}
	client.check("/exposures?as_of=12", "operator", "", "", 200, `{"has_more":false,"exposures":[]}`)
	client.check("/deployments/two?as_of=bad", "north-reader", "", "", 404, "not_found")
	for _, path := range []string{"/summary", "/exposures", "/deployments/one"} {
		for _, invalid := range []string{"", "-1", "0.1", "13", "1&as_of=2", "2e0"} {
			client.check(path+"?as_of="+invalid, "operator", "", "", 422, "validation_failed")
		}
	}
}

func TestStageTwoFloor(test *testing.T) {
	client := setup(test)
	initial, _ := decode([]byte(seed))
	data := append(event{Path: "/_test/reset", Body: initial}.line(), previousBoundary...)
	const release = `{"day":5,"package":"lib","ecosystem":"heron","version":"2"}`
	body, _ := decode([]byte(release))
	data = append(data, event{Path: "/releases", Key: "from2", Body: body}.line()...)
	client.api.store.replace(data)
	old := strings.Replace(client.check("/_test/export", "", "", "", 200, ""), format, "exposure-2", 1)
	client.check("/_test/import", "", "", old, 204, "")
	client.check("/plans", "operator", "later", `{"day":9,"slots":0}`, 201, "")
	client.check("/_test/import", "", "", client.check("/_test/export", "", "", "", 200, ""), 204, "")
	client.check("/releases", "publisher", "from2", release, 201, `{"release":`+release+`}`)
	for _, path := range []string{"/summary", "/exposures", "/deployments/one"} {
		client.check(path+"?as_of=4", "operator", "", "", 422, "validation_failed")
		client.check(path+"?as_of=5", "operator", "", "", 200, "")
	}
}
