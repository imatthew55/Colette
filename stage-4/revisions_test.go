package main

import (
	"fmt"
	"strings"
	"testing"
)

func (client *fixture) summary(query string, date, count, overdue, exploited, risk int) {
	client.test.Helper()
	client.check("/summary"+query, "operator", "", "", 200, fmt.Sprintf(`{"day":%d,"open_exposures":%d,"overdue":%d,"exploited_open":%d,"risk":%d}`, date, count, overdue, exploited, risk))
}

func (client *fixture) exposure(query string, opened, due int, until string, exploited, overdue bool) {
	client.test.Helper()
	client.check("/exposures"+query, "north-reader", "", "", 200, fmt.Sprintf(`{"exposures":[{"deployment_id":"one","advisory_id":"A","ecosystem":"plain","package":"lib","version":"1.9.0","via":["lib"],"opened_day":%d,"fix_by":%d,"accepted_until":%s,"exploited":%t,"overdue":%t}],"has_more":false}`, opened, due, until, exploited, overdue))
}

func TestAmendmentsWithdrawalAndDiscovery(test *testing.T) {
	client := setup(test)
	client.release("lib", "1.9.0")
	client.check("/deployments/one/scans", "inventory", "init", scan, 200, "")
	client.publish("A", "lib", affected, 40, 2)
	const amend = "/advisories/A/amendments"
	const flag = "/advisories/A/exploited"
	const withdraw = "/advisories/A/withdrawal"
	client.check(amend, "operator", "", "{", 403, "forbidden")
	client.check("/advisories/unknown/amendments", "publisher", "", "{", 404, "not_found")
	for _, bad := range []string{`{"day":2}`, `{"day":2,"severity":null}`, `{"day":2,"severity":101}`, `{"day":2,"ranges":[]}`, `{"day":2,"ranges":[{"introduced":"1","fixed":null}]}`, `{"day":2,"severity":1,"likelihood":1}`} {
		client.check(amend, "publisher", "bad", bad, 422, "validation_failed")
	}
	for _, bad := range []string{"-1", "3", "null", "false", "1.2"} {
		client.check(flag, "publisher", "bad", `{"day":2,"since":`+bad+`}`, 422, "validation_failed")
	}
	client.check(flag, "publisher", "early", `{"day":99,"since":1}`, 409, "before_publication")
	client.check(amend, "publisher", "raise", `{"day":10,"severity":90}`, 200, "")
	client.exposure("?as_of=9", 2, 92, "null", false, false)
	client.exposure("", 2, 9, "null", false, true)
	client.summary("", 10, 1, 1, 0, 1350)
	client.check(flag, "publisher", "late", `{"day":12,"since":9}`, 200, "")
	client.summary("?as_of=10&known=11", 10, 1, 1, 0, 1350)
	client.summary("?as_of=10&known=12", 10, 1, 1, 1, 13500)
	client.summary("?as_of=9", 9, 1, 0, 1, 1200)
	client.summary("?as_of=8", 8, 1, 0, 0, 120)
	client.check(amend, "publisher", "lower", `{"day":12,"severity":0}`, 200, "")
	client.exposure("", 2, 182, "null", true, false)
	client.check(amend, "publisher", "close", `{"day":13,"ranges":[{"introduced":"2.0.0","fixed":null}]}`, 200, "")
	client.summary("", 13, 0, 0, 0, 0)
	body := `{"day":13,"ranges":` + affected + `,"severity":70}`
	receipt := client.check(amend, "publisher", "reopen", body, 200, "")
	client.exposure("", 13, 43, "null", true, false)
	client.check(withdraw, "publisher", "bad", `{"day":14,"severity":0}`, 422, "validation_failed")
	client.check(withdraw, "publisher", "withdraw", `{"day":14}`, 200, `{"advisory":{"advisory_id":"A","ecosystem":"plain","package":"lib","ranges":`+affected+`,"severity":70,"likelihood":1000,"published_day":2,"exploited_day":9,"amended_day":13,"withdrawn_day":14}}`)
	for _, path := range []string{withdraw, flag, amend} {
		payload := `{"day":14}`
		if path == amend {
			payload = `{"day":14,"severity":50}`
		}
		client.check(path, "publisher", path, payload, 409, "withdrawn")
	}
	client.check(amend, "publisher", "reopen", body, 200, receipt)
	client.summary("", 14, 0, 0, 0, 0)
	client.exposure("?as_of=13", 13, 43, "null", true, false)
}

func TestMissingAmendmentRetainsRefusalAcrossPublication(test *testing.T) {
	client := setup(test)
	const path = "/advisories/A/amendments"
	const body = `{"day":0,"ranges":[{"introduced":"1!2","fixed":null}]}`
	client.check(path, "publisher", "missing", body, 404, "not_found")
	client.publish("A", "lib", affected, 90, 0)
	client.check("/_test/import", "", "", client.check("/_test/export", "", "", "", 200, ""), 204, "")
	client.check(path, "publisher", "missing", body, 404, "not_found")
	client.check(path, "publisher", "fresh", body, 422, "validation_failed")
	client.check(path, "publisher", "missing", `{"day":0,"severity":50}`, 409, "idempotency_key_reuse")
}

func TestLateScanPrefixAndMoments(test *testing.T) {
	client := setup(test)
	client.release("lib", "1.9.0")
	client.publish("A", "lib", affected, 90, 0)
	const path = "/deployments/one/scans"
	client.check(path, "inventory", "start", scan, 200, "")
	client.check("/advisories/A/amendments", "publisher", "edit", `{"day":3,"severity":80}`, 200, "")
	client.check(path, "inventory", "same", strings.Replace(scan, ":0", ":5", 1), 200, "")
	latest := client.check("/deployments/one/changes", "operator", "change", `{"day":14,"criticality":5}`, 200, "")
	client.summary("?as_of=4", 4, 1, 0, 0, 240)
	client.check(path, "inventory", "zero", `{"day":0,"packages":[]}`, 200, latest)
	client.summary("?as_of=4", 4, 0, 0, 0, 0)
	client.exposure("?as_of=4&known=13", 0, 30, "null", false, false)
	client.exposure("", 5, 35, "null", false, false)
	client.check(path, "inventory", "three", strings.Replace(scan, ":0", ":3", 1), 200, latest)
	client.exposure("?as_of=5&known=14", 3, 33, "null", false, false)
	client.check("/plans", "operator", "step", `{"day":15,"slots":0}`, 201, "")
	client.check(path, "inventory", "stale", scan, 409, "stale_time")
	client.check(path, "inventory", "one", strings.Replace(scan, ":0", ":1", 1), 200, latest)
	client.check(path, "inventory", "zero", `{"day":0,"packages":[]}`, 200, latest)
	client.check("/advisories/A/amendments", "publisher", "stale", `{"day":14,"severity":90}`, 409, "stale_time")
	client.check("/_test/import", "", "", client.check("/_test/export", "", "", "", 200, ""), 204, "")
	client.exposure("?as_of=5&known=13", 0, 30, "null", false, false)
	client.exposure("?as_of=5&known=14", 3, 33, "null", false, false)
	client.exposure("?as_of=5&known=15", 1, 31, "null", false, false)
	client.exposure("?as_of=1", 1, 8, "null", false, false)
	client.summary("", 15, 1, 0, 0, 400)
	for _, query := range []string{"known=1", "as_of=5&known=4", "as_of=0&known=16", "as_of=1&known=2&known=3", "as_of=0&known=", "as_of=1&known=2.0"} {
		for _, endpoint := range []string{"/exposures", "/summary"} {
			client.check(endpoint+"?"+query, "operator", "", "", 422, "validation_failed")
		}
	}
}

func TestLateOriginsAndTiedAmendment(test *testing.T) {
	client := setup(test)
	client.require("lib", "1", "")
	client.require("app", "1", edge("lib", `"2"`, "null"))
	const path = "/deployments/one/scans"
	client.check(path, "inventory", "lib", `{"day":0,"packages":[{"ecosystem":"heron","package":"lib","version":"1"}]}`, 200, "")
	client.check("/advisories", "publisher", "A", `{"ecosystem":"heron","advisory_id":"A","package":"lib","severity":90,"likelihood":1,"day":0,"ranges":[{"introduced":null,"fixed":"2"}]}`, 201, "")
	client.check("/advisories/A/amendments", "publisher", "wide", `{"day":3,"ranges":[{"introduced":null,"fixed":"3"}]}`, 200, "")
	client.check("/plans", "operator", "clock", `{"day":7,"slots":0}`, 201, "")
	client.check(path, "inventory", "empty", `{"day":3,"packages":[]}`, 200, "")
	client.check(path, "inventory", "both", `{"day":3,"packages":[{"ecosystem":"heron","package":"lib","version":"0!1.0"},{"ecosystem":"heron","package":"app","version":"1"}]}`, 200, "")
	for _, row := range []struct {
		known, opened int
		ver, via      string
	}{{6, 0, "1", "lib"}, {7, 3, "0!1.0", "app"}} {
		client.check(fmt.Sprintf("/exposures?as_of=3&known=%d", row.known), "operator", "", "", 200, fmt.Sprintf(`{"exposures":[{"deployment_id":"one","advisory_id":"A","ecosystem":"heron","package":"lib","version":%q,"via":[%q],"opened_day":%d,"fix_by":%d,"accepted_until":null,"exploited":false,"overdue":false}],"has_more":false}`, row.ver, row.via, row.opened, row.opened+7))
	}
}

func TestAcceptanceIntervalsAndFailedPlans(test *testing.T) {
	client := setup(test)
	client.release("lib", "1.9.0")
	client.release("lib", "1.11.0")
	const endpoint = "/acceptances"
	const accept = `{"deployment_id":"one","advisory_id":"A","day":0,"until":7}`
	client.check(endpoint, "inventory", "bad", accept, 403, "forbidden")
	client.check(endpoint, "south-reader", "other", accept, 404, "not_found")
	client.check(endpoint, "operator", "bad", strings.Replace(accept, ":7", ":null", 1), 422, "validation_failed")
	client.check(endpoint, "operator", "bad", strings.Replace(accept, ":0", ":8", 1), 422, "validation_failed")
	client.check(endpoint, "operator", "missing", accept, 409, "not_exposed")
	client.publish("A", "lib", affected, 90, 0)
	client.check("/deployments/one/scans", "inventory", "init", scan, 200, "")
	client.check(endpoint, "operator", "missing", accept, 409, "not_exposed")
	client.check("/advisories/A/exploited", "publisher", "flag", `{"day":0}`, 200, "")
	first := client.check(endpoint, "north-reader", "initial", accept, 201, `{"acceptance":{"deployment_id":"one","advisory_id":"A","from":0,"until":7}}`)
	client.check(endpoint, "operator", "long", `{"deployment_id":"one","advisory_id":"A","day":1,"until":14}`, 201, "")
	client.check(endpoint, "operator", "short", `{"deployment_id":"one","advisory_id":"A","day":2,"until":10}`, 201, "")
	client.check("/deployments/one/scans", "inventory", "close", `{"day":2,"packages":[]}`, 200, "")
	client.check("/deployments/one/scans", "inventory", "reopen", strings.Replace(scan, ":0", ":3", 1), 200, "")
	client.check("/plans", "operator", "accepted", `{"day":14,"slots":1}`, 201, `{"plan":{"day":14,"slots":1,"upgrades":[]}}`)
	client.exposure("?as_of=0", 0, 7, "7", true, false)
	client.exposure("", 3, 10, "14", true, false)
	client.summary("", 14, 1, 0, 1, 0)
	for _, date := range []int{15, 21} {
		client.check("/plans", "operator", fmt.Sprint(date), fmt.Sprintf(`{"day":%d,"slots":1}`, date), 201, fmt.Sprintf(`{"plan":{"day":%d,"slots":1,"upgrades":[{"deployment_id":"one","ecosystem":"plain","package":"lib","version":"1.11.0"}]}}`, date))
	}
	client.check(endpoint, "operator", "gap", `{"deployment_id":"one","advisory_id":"A","day":22,"until":22}`, 201, "")
	client.check("/tokens", "operator", "rotate", `{"day":22,"team_id":"north","token":"replacement"}`, 200, "")
	client.check("/_test/import", "", "", client.check("/_test/export", "", "", "", 200, ""), 204, "")
	client.check(endpoint, "replacement", "initial", accept, 201, first)
	client.summary("?as_of=21", 21, 1, 1, 1, 13500)
	client.summary("", 22, 1, 0, 1, 0)
}

func TestAcceptedDependencyCanStillMove(test *testing.T) {
	client := setup(test)
	for _, version := range []string{"1", "2"} {
		client.require("lib", version, "")
		client.require("app", version, edge("lib", `"`+version+`"`, "null"))
	}
	for _, pkg := range []string{"app", "lib"} {
		client.check("/advisories", "publisher", pkg, fmt.Sprintf(`{"ecosystem":"heron","advisory_id":%q,"package":%q,"severity":90,"likelihood":1,"day":0,"ranges":[{"introduced":null,"fixed":"2"}]}`, pkg, pkg), 201, "")
	}
	client.check("/deployments/one/scans", "inventory", "both", `{"day":0,"packages":[{"ecosystem":"heron","package":"lib","version":"1"},{"ecosystem":"heron","package":"app","version":"1"}]}`, 200, "")
	client.check("/acceptances", "operator", "accept", `{"deployment_id":"one","advisory_id":"lib","day":0,"until":7}`, 201, "")
	client.check("/plans", "operator", "small", `{"day":0,"slots":1}`, 201, `{"plan":{"day":0,"slots":1,"upgrades":[]}}`)
	client.check("/plans", "operator", "large", `{"day":1,"slots":2}`, 201, `{"plan":{"day":1,"slots":2,"upgrades":[{"deployment_id":"one","ecosystem":"heron","package":"app","version":"2"},{"deployment_id":"one","ecosystem":"heron","package":"lib","version":"2"}]}}`)
}

func TestStageThreeScanAndKnowledgeFloors(test *testing.T) {
	client := setup(test)
	initial, _ := decode([]byte(seed))
	data := append(event{Path: "/_test/reset", Body: initial}.line(), previousBoundary...)
	release, _ := decode([]byte(`{"day":3,"package":"lib","version":"1.9.0"}`))
	data = append(data, event{Path: "/releases", Key: "from2", Body: release}.line()...)
	data = append(data, stageThreeBoundary...)
	const published = `{"day":10,"advisory_id":"A","package":"lib","ranges":` + affected + `,"severity":70,"likelihood":0}`
	body, _ := decode([]byte(published))
	data = append(data, event{Path: "/advisories", Key: "from3", Body: body}.line()...)
	client.api.store.replace(data)
	old := strings.Replace(client.check("/_test/export", "", "", "", 200, ""), format, "exposure-3", 1)
	client.check("/_test/import", "", "", old, 204, "")
	client.check("/plans", "operator", "later", `{"day":12,"slots":0}`, 201, "")
	client.check("/_test/import", "", "", client.check("/_test/export", "", "", "", 200, ""), 204, "")
	client.check("/advisories", "publisher", "from3", published, 201, `{"advisory":{"advisory_id":"A","ecosystem":"plain","package":"lib","ranges":`+affected+`,"severity":70,"likelihood":0,"published_day":10,"exploited_day":null}}`)
	client.check("/summary?as_of=2", "operator", "", "", 422, "validation_failed")
	client.summary("?as_of=3", 3, 0, 0, 0, 0)
	client.check("/summary?as_of=3&known=9", "operator", "", "", 422, "validation_failed")
	client.summary("?as_of=3&known=10", 3, 0, 0, 0, 0)
	client.check("/deployments/one/scans", "inventory", "early", strings.Replace(scan, ":0", ":9", 1), 409, "stale_time")
	client.check("/deployments/one/scans", "inventory", "floor", strings.Replace(scan, ":0", ":10", 1), 200, "")
	client.summary("?as_of=10&known=10", 10, 0, 0, 0, 0)
	client.summary("?as_of=10", 10, 1, 0, 0, 210)
}
