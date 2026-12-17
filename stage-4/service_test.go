package main

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
)

const seed = `{"teams":[{"team_id":"north","token":"north-reader"},{"team_id":"south","token":"south-reader"}],
"deployments":[{"deployment_id":"two","team_id":"south","criticality":2,"windows":[0]},
{"deployment_id":"one","team_id":"north","criticality":3,"windows":[0,1]}],
"feed_token":"publisher","scanner_token":"inventory","ops_token":"operator"}`

type fixture struct {
	api  *service
	test *testing.T
}

func setup(test *testing.T) *fixture {
	store, fleet := load(filepath.Join(test.TempDir(), "events"))
	client := &fixture{&service{store: store, fleet: fleet}, test}
	test.Cleanup(func() { client.api.store.file.Close() })
	client.check("/_test/reset", "", "", seed, 204, "")
	return client
}

func (client *fixture) call(path, token, key, body string) (int, string) {
	method := "POST"
	if body == "" {
		method = "GET"
	}
	request := httptest.NewRequest(method, path, strings.NewReader(body))
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	if key != "" {
		request.Header.Set("Idempotency-Key", key)
	}
	writer := httptest.NewRecorder()
	client.api.ServeHTTP(writer, request)
	return writer.Code, writer.Body.String()
}

func (client *fixture) check(path, token, key, body string, status int, expected string) string {
	client.test.Helper()
	code, result := client.call(path, token, key, body)
	if code != status {
		client.test.Fatalf("%s: expected %d, got %d: %s", path, status, code, result)
	}
	if status >= 400 {
		var envelope struct {
			Error struct{ Code, Message string }
		}
		if json.Unmarshal([]byte(result), &envelope) != nil || envelope.Error.Code != expected || envelope.Error.Message == "" {
			client.test.Fatalf("%s: expected %s, got %s", path, expected, result)
		}
	} else if expected != "" {
		got, gotOK := decode([]byte(result))
		want, wantOK := decode([]byte(expected))
		if !gotOK || !wantOK || !reflect.DeepEqual(got, want) {
			client.test.Fatalf("%s: expected %s, got %s", path, expected, result)
		}
	}
	return result
}

func (client *fixture) release(pkg, ver string) {
	client.test.Helper()
	body := fmt.Sprintf(`{"package":%q,"version":%q,"day":0}`, pkg, ver)
	client.check("/releases", "publisher", pkg+ver, body, 201, `{"release":{"requires":[],"ecosystem":"plain",`+body[1:]+`}`)
}

func (client *fixture) publish(id, pkg, ranges string, severity, date int) string {
	client.test.Helper()
	body := fmt.Sprintf(`{"advisory_id":%q,"package":%q,"ranges":%s,"severity":%d,"likelihood":1000,"day":%d}`, id, pkg, ranges, severity, date)
	return client.check("/advisories", "publisher", id, body, 201, "")
}

const scan = `{"day":0,"packages":[{"package":"lib","version":"1.9.0"}]}`
const affected = `[{"introduced":null,"fixed":"1.11.0"}]`

func TestValidationAndOrder(test *testing.T) {
	client := setup(test)
	client.check("/health", "", "", "", 200, "")
	client.check("/deployments/missing/scans", "", "", "{", 401, "unauthenticated")
	client.check("/deployments/missing/scans", "operator", "", "{", 403, "forbidden")
	client.check("/deployments/missing/scans", "inventory", "", "{", 404, "not_found")
	client.check("/deployments/two", "north-reader", "", "", 404, "not_found")
	client.check("/summary", "north-reader", "", "", 403, "forbidden")
	client.check("/deployments/one", "north-reader", "", "", 200, `{"deployment":{"deployment_id":"one","team_id":"north","criticality":3,"windows":[0,1],"packages":[],"last_scan_day":null}}`)
	for _, bad := range []string{`[0,0]`, `[7]`, `[]`, `[false]`, `[1.0]`, `null`} {
		client.check("/_test/reset", "", "", strings.Replace(seed, "[0,1]", bad, 1), 422, "validation_failed")
	}
	for _, bad := range []string{`0.00.0`, `1.2.3.4`, `1.2`, `1.2.-1`, `1.2.1000000000`, `+1.0.0`, `1.0.0\n`} {
		client.check("/releases", "publisher", "bad", `{"day":0,"package":"lib","version":"`+bad+`"}`, 422, "validation_failed")
	}
	for _, bad := range []string{`[]`, `[{"introduced":"1.10.0","fixed":"1.9.0"}]`, `[{"introduced":null}]`, `[{"introduced":null,"fixed":null,"extra":1}]`} {
		client.check("/advisories", "publisher", "bad", `{"advisory_id":"a","day":0,"package":"lib","ranges":`+bad+`,"severity":1,"likelihood":1}`, 422, "validation_failed")
	}
	for _, bad := range []string{`{`, `null`, `{} {}`, `{"day":0,"packages":[{"package":"lib","version":"1.0.0","extra":1}]}`, `{"day":0,"packages":[{"package":"lib","version":"1.0.0"},{"package":"lib","version":"2.0.0"}]}`} {
		client.check("/deployments/one/scans", "inventory", "bad", bad, 422, "validation_failed")
	}
	for _, bad := range []string{`{"day":1,"token":"new","role":"ops"}`, `{"day":1,"token":"new","role":"scanner","team_id":"north"}`} {
		client.check("/tokens", "operator", "bad", bad, 422, "validation_failed")
	}
	for _, key := range []string{"", strings.Repeat("a", 201)} {
		client.check("/plans", "operator", key, `{"day":0,"slots":0}`, 422, "validation_failed")
	}
	client.check("/plans", "operator", strings.Repeat("a", 200), `{"day":0,"slots":0}`, 201, `{"plan":{"day":0,"slots":0,"upgrades":[]}}`)
}

func TestLifetimesAndReads(test *testing.T) {
	client := setup(test)
	client.release("lib", "1.9.0")
	client.release("lib", "1.10.0")
	client.release("lib", "1.11.0")
	client.publish("B", "lib", affected, 90, 0)
	client.check("/deployments/one/scans", "inventory", "first", scan, 200, "")
	client.check("/deployments/two/scans", "inventory", "other", scan, 200, "")
	client.publish("A", "lib", affected, 70, 2)
	client.check("/advisories/B/exploited", "publisher", "flag", `{"day":3}`, 200, "")
	client.check("/advisories/B/exploited", "publisher", "again", `{"day":20}`, 409, "already_exploited")
	client.check("/deployments/one/changes", "operator", "priority", `{"day":7,"criticality":5,"windows":[2]}`, 200, "")
	client.check("/summary", "operator", "", "", 200, `{"day":7,"open_exposures":4,"overdue":0,"exploited_open":2,"risk":6790}`)
	client.check("/deployments/one/scans", "inventory", "update", `{"day":8,"packages":[{"package":"lib","version":"1.10.0"}]}`, 200, "")
	client.check("/summary", "operator", "", "", 200, `{"day":8,"open_exposures":4,"overdue":2,"exploited_open":2,"risk":31990}`)
	client.check("/exposures?limit=1", "operator", "", "", 200, `{"has_more":true,"exposures":[{"deployment_id":"one","advisory_id":"A","ecosystem":"plain","package":"lib","version":"1.10.0","via":["lib"],"accepted_until":null,"opened_day":2,"fix_by":32,"exploited":false,"overdue":false}]}`)
	client.check("/exposures?after=one%2FA", "north-reader", "", "", 200, `{"has_more":false,"exposures":[{"deployment_id":"one","advisory_id":"B","ecosystem":"plain","package":"lib","version":"1.10.0","via":["lib"],"accepted_until":null,"opened_day":0,"fix_by":7,"exploited":true,"overdue":true}]}`)
	client.check("/exposures?deployment_id=two", "north-reader", "", "", 404, "not_found")
	for _, query := range []string{"limit=0", "limit=501", "after=one", "after=one/A/B", "after=/A"} {
		client.check("/exposures?"+query, "operator", "", "", 422, "validation_failed")
	}
	client.check("/deployments/one/scans", "inventory", "gone", `{"day":8,"packages":[]}`, 200, "")
	client.check("/deployments/one/scans", "inventory", "back", strings.Replace(scan, `"day":0`, `"day":9`, 1), 200, "")
	client.check("/exposures?after=one/A&deployment_id=one", "operator", "", "", 200, `{"has_more":false,"exposures":[{"deployment_id":"one","advisory_id":"B","ecosystem":"plain","package":"lib","version":"1.9.0","via":["lib"],"accepted_until":null,"opened_day":9,"fix_by":16,"exploited":true,"overdue":false}]}`)
}

func TestPlanNetRiskAndFill(test *testing.T) {
	client := setup(test)
	for _, ver := range []string{"1.9.0", "1.10.0", "1.11.0", "1.12.0"} {
		client.release("lib", ver)
	}
	client.publish("A", "lib", `[{"introduced":null,"fixed":"1.10.0"},{"introduced":"1.9.0","fixed":"1.11.0"}]`, 40, 0)
	client.publish("B", "lib", `[{"introduced":"1.11.0","fixed":"1.12.0"}]`, 100, 0)
	client.publish("C", "lib", `[{"introduced":"1.12.0","fixed":null}]`, 50, 0)
	client.check("/deployments/one/scans", "inventory", "first", scan, 200, "")
	client.check("/deployments/two/scans", "inventory", "second", scan, 200, "")
	client.check("/plans", "operator", "plan", `{"day":0,"slots":1}`, 201, `{"plan":{"day":0,"slots":1,"upgrades":[{"deployment_id":"two","ecosystem":"plain","package":"lib","version":"1.12.0"}]}}`)
	client.check("/plans", "operator", "another", `{"day":0,"slots":2}`, 409, "already_planned")
	client.check("/plans", "operator", "next", `{"day":1,"slots":1000}`, 201, `{"plan":{"day":1,"slots":1000,"upgrades":[{"deployment_id":"one","ecosystem":"plain","package":"lib","version":"1.12.0"}]}}`)
	client.check("/summary", "operator", "", "", 200, `{"day":1,"open_exposures":2,"overdue":0,"exploited_open":0,"risk":200}`)
}

func TestJournalRetriesRotationAndImport(test *testing.T) {
	client := setup(test)
	path := "/deployments/one/scans"
	client.check(path, "inventory", "first", scan, 409, "unknown_release")
	client.release("lib", "1.9.0")
	result := client.check(path, "inventory", "second", scan, 200, "")
	client.check("/tokens", "operator", "second", `{"role":"scanner","token":"replacement","day":1}`, 200, `{"token":{"role":"scanner","day":1}}`)
	client.check(path, "inventory", "second", scan, 401, "unauthenticated")
	client.check("/tokens", "operator", "third", `{"team_id":"north","token":"inventory","day":1}`, 409, "token_taken")
	client.check(path, "replacement", "later", `{"day":2,"packages":[]}`, 200, "")
	client.check(path, "replacement", "second", `{"day":2}`, 422, "validation_failed")
	client.check(path, "replacement", "second", `{"day":2,"packages":[]}`, 409, "idempotency_key_reuse")
	client.check("/deployments/two/scans", "replacement", "second", scan, 409, "idempotency_key_reuse")
	client.check(path, "replacement", "late", scan, 200, `{"deployment":{"deployment_id":"one","team_id":"north","criticality":3,"windows":[0,1],"packages":[],"last_scan_day":2}}`)
	exported := client.check("/_test/export", "", "", "", 200, "")
	client.check("/_test/reset", "", "", seed, 204, "")
	client.check("/_test/import", "", "", exported, 204, "")
	client.check("/_test/import", "", "", strings.Replace(exported, `"sha256":"`, `"sha256":"0`, 1), 422, "validation_failed")
	store := client.api.store
	store.append([]byte(`{"path":"/plans"`))
	must(store.file.Close())
	client.api.store, client.api.fleet = load(store.path)
	client.check(path, "replacement", "first", scan, 409, "unknown_release")
	client.check(path, "replacement", "second", `{"packages":[{"version":"1.9.0","package":"lib"}],"day":0}`, 200, result)
	client.check("/summary", "operator", "", "", 200, `{"day":2,"open_exposures":0,"overdue":0,"exploited_open":0,"risk":0}`)
	client.check("/plans", "operator", "big", `{"day":1000000000000000000000000000000,"slots":0}`, 201, `{"plan":{"day":1000000000000000000000000000000,"slots":0,"upgrades":[]}}`)
	client.check(path, "replacement", "stale", scan, 409, "stale_time")
}

func TestConcurrentRetries(test *testing.T) {
	client := setup(test)
	var group sync.WaitGroup
	for index := 0; index < 50; index++ {
		group.Add(1)
		go func() {
			defer group.Done()
			code, _ := client.call("/plans", "operator", "plan", `{"day":1,"slots":5}`)
			if code != 201 {
				test.Errorf("duplicate returned %d", code)
			}
		}()
	}
	group.Wait()
	client.check("/plans", "operator", "fresh", `{"day":1,"slots":5}`, 409, "already_planned")
}

func TestBoundaryDaysAndRefusals(test *testing.T) {
	client := setup(test)
	for index, severity := range []int{0, 39, 40, 69, 70, 89, 90, 100} {
		client.publish(fmt.Sprintf("adv%d", index), "lib", affected, severity, 0)
	}
	client.release("lib", "1.9.0")
	client.check("/releases", "publisher", "dup", `{"day":5,"package":"lib","version":"1.9.0"}`, 409, "already_released")
	client.check("/advisories", "publisher", "dup-adv", `{"day":9,"advisory_id":"adv0","package":"lib","ranges":`+affected+`,"severity":1,"likelihood":1}`, 409, "already_exists")
	client.check("/deployments/one/scans", "inventory", "on", scan, 200, "")
	payload := client.check("/exposures", "operator", "", "", 200, "")
	var page struct {
		Exposures []struct {
			FixBy int `json:"fix_by"`
		}
	}
	if json.Unmarshal([]byte(payload), &page) != nil || len(page.Exposures) != 8 {
		test.Fatal(payload)
	}
	for index, want := range []int{180, 180, 90, 90, 30, 30, 7, 7} {
		if page.Exposures[index].FixBy != want {
			test.Errorf("deadline %d: want %d, got %d", index, want, page.Exposures[index].FixBy)
		}
	}
	client.check("/tokens", "operator", "none", `{"team_id":"missing","day":2,"token":"replacement"}`, 404, "not_found")
	client.check("/tokens", "operator", "team", `{"team_id":"north","day":1,"token":"replacement"}`, 200, `{"token":{"team_id":"north","day":1}}`)
	client.check("/exposures", "north-reader", "", "", 401, "unauthenticated")
	client.check("/exposures", "replacement", "", "", 200, payload)
	client.check("/advisories/adv0", "operator", "", "", 200, `{"advisory":{"advisory_id":"adv0","ecosystem":"plain","package":"lib","ranges":`+affected+`,"severity":0,"likelihood":1000,"published_day":0,"exploited_day":null,"amended_day":null,"withdrawn_day":null}}`)
}

func TestMissingPathReceipt(test *testing.T) {
	client := setup(test)
	const flag = "/advisories/A/exploited"
	const today = `{"day":0}`
	client.check(flag, "publisher", "", "{", 404, "not_found")
	client.check(flag, "publisher", "K", today, 404, "not_found")
	client.check(flag, "publisher", "K", `{"day":1}`, 404, "not_found")
	publication := client.publish("A", "lib", affected, 90, 0)
	client.check("/advisories/B/exploited", "publisher", "A", today, 404, "not_found")
	if client.publish("A", "lib", affected, 90, 0) != publication {
		test.Fatal("missing path displaced an earlier receipt")
	}
	checkRetry := func() {
		test.Helper()
		client.check(flag, "publisher", "K", today, 404, "not_found")
		client.check(flag, "publisher", "K", `{"day":1}`, 409, "idempotency_key_reuse")
		client.check("/advisories/A", "operator", "", "", 200, publication)
	}
	checkRetry()
	exported := client.check("/_test/export", "", "", "", 200, "")
	client.check("/_test/reset", "", "", seed, 204, "")
	client.check("/_test/import", "", "", exported, 204, "")
	checkRetry()
	store := client.api.store
	must(store.file.Close())
	client.api.store, client.api.fleet = load(store.path)
	checkRetry()
	client.check(flag, "publisher", "fresh", today, 200, "")
	client.check("/deployments/absent/scans", "inventory", "K", scan, 404, "not_found")
	client.check("/deployments/one/scans", "inventory", "K", scan, 409, "idempotency_key_reuse")
}

func TestRejectNoncanonicalExport(test *testing.T) {
	client := setup(test)
	snapshot := client.check("/_test/export", "", "", "", 200, "")
	client.check("/releases", "publisher", "release", `{"day":6,"package":"lib","version":"1.0.0"}`, 201, "")
	for _, suffix := range []string{`\n`, `\r`, `\r\n`} {
		altered := strings.Replace(snapshot, `","format":`, suffix+`","format":`, 1)
		if altered == snapshot {
			test.Fatal("export fixture was not changed")
		}
		client.check("/_test/import", "", "", altered, 422, "validation_failed")
		client.check("/summary", "operator", "", "", 200, `{"day":6,"open_exposures":0,"overdue":0,"exploited_open":0,"risk":0}`)
	}
	client.check("/_test/import", "", "", snapshot, 204, "")
}
