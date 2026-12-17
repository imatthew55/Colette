package main

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"testing"
)

func TestSummaryMasksAcrossDistinctBounds(test *testing.T) {
	client := setup(test)
	for patch := 0; patch < 30; patch++ {
		client.release("lib", fmt.Sprintf("1.0.%d", patch))
	}
	scanAt := func(dep string, date, patch int) {
		body := fmt.Sprintf(`{"day":%d,"packages":[{"package":"lib","version":"1.0.%d"}]}`, date, patch)
		client.check("/deployments/"+dep+"/scans", "inventory", dep+body, body, 200, "")
	}
	scanAt("one", 0, 0)
	for index := 0; index < 130; index++ {
		if index == 64 {
			scanAt("two", 0, 18)
		}
		bounds := fmt.Sprintf(`[{"introduced":null,"fixed":"1.0.%d"}]`, 10+index%20)
		client.publish(strconv.Itoa(index), "lib", bounds, []int{90, 70, 40, 39}[index%4], 0)
	}
	client.check("/acceptances", "operator", "accept", `{"day":1,"until":100,"deployment_id":"one","advisory_id":"64"}`, 201, "")
	client.check("/advisories/64/exploited", "publisher", "flag", `{"day":8,"since":0}`, 200, "")
	scanAt("two", 9, 3)
	client.check("/advisories/128/amendments", "publisher", "edit", `{"day":10,"ranges":[{"introduced":"1.0.14","fixed":null}]}`, 200, "")
	client.check("/advisories/127/withdrawal", "publisher", "drop", `{"day":10}`, 200, "")
	client.check("/plans", "operator", "clock", `{"day":14,"slots":0}`, 201, "")
	scanAt("one", 7, 19)
	scanAt("two", 6, 29)
	scanAt("one", 7, 5)
	client.check("/plans", "operator", "next", `{"day":19,"slots":0}`, 201, "")
	scanAt("one", 5, 28)
	scanAt("one", 8, 24)
	scanAt("two", 10, 7)
	client.check("/plans", "operator", "end", `{"day":200,"slots":0}`, 201, "")
	for _, known := range []int{200, 19, 13, 14, 7, 18} {
		for _, date := range []int{0, 5, 6, 7, 8, 9, 10, 13, 14, 17, 18, 19, 30, 31, 90, 91, 100, 101, 180, 181, 200} {
			if date > known {
				continue
			}
			query := fmt.Sprintf("?as_of=%d&known=%d", date, known)
			var page struct {
				Rows []struct {
					Deployment         string `json:"deployment_id"`
					Advisory           string `json:"advisory_id"`
					Until              *int   `json:"accepted_until"`
					Overdue, Exploited bool
				} `json:"exposures"`
			}
			body := client.check("/exposures"+query+"&limit=500", "operator", "", "", 200, "")
			if err := json.Unmarshal([]byte(body), &page); err != nil {
				test.Fatal(err)
			}
			var overdue, exploited, risk int
			for _, row := range page.Rows {
				index, err := strconv.Atoi(row.Advisory)
				if err != nil {
					test.Fatal(err)
				}
				weight := []int{90, 70, 40, 39}[index%4] * map[string]int{"one": 3, "two": 2}[row.Deployment]
				if row.Overdue {
					overdue++
					weight *= 5
				}
				if row.Exploited {
					exploited++
					weight *= 10
				}
				if row.Until == nil {
					risk += weight
				}
			}
			client.summary(query, date, len(page.Rows), overdue, exploited, risk)
		}
	}
}

func TestSummaryUnboundedCutoff(test *testing.T) {
	client := setup(test)
	client.release("lib", "1.9.0")
	client.publish("A", "lib", affected, 90, 0)
	start := day("99999999999999999999999999999999999999999999999999")
	client.check("/deployments/one/scans", "inventory", "late-century", strings.Replace(scan, ":0", ":"+string(start), 1), 200, "")
	client.check("/plans", "operator", "advance", `{"day":`+string(start.add(8))+`,"slots":0}`, 201, "")
	for offset, risk := range []int{270, 1350} {
		date := start.add(7 + int64(offset))
		client.check("/summary?as_of="+string(date), "operator", "", "", 200, fmt.Sprintf(`{"day":%s,"open_exposures":1,"overdue":%d,"exploited_open":0,"risk":%d}`, date, offset, risk))
	}
}

func TestSummaryCoverageAcrossScanBoundaries(test *testing.T) {
	client := setup(test)
	client.release("lib", "1.9.0")
	client.release("lib", "1.12.0")
	client.check("/deployments/one/scans", "inventory", "init", scan, 200, "")
	client.publish("A", "lib", affected, 90, 0)
	client.publish("B", "lib", affected, 100, 0)
	client.check("/plans", "operator", "clock", `{"day":8,"slots":0}`, 201, "")
	client.summary("", 8, 2, 2, 0, 2850)
	const widen = `{"day":8,"ranges":[{"introduced":null,"fixed":"2.0.0"}]}`
	client.check("/advisories/A/amendments", "publisher", "first", widen, 200, "")
	client.check("/deployments/one/scans", "inventory", "switch", `{"day":8,"packages":[{"package":"lib","version":"1.12.0"}]}`, 200, "")
	client.check("/advisories/B/amendments", "publisher", "second", widen, 200, "")
	client.summary("", 8, 2, 1, 0, 1650)
	client.check("/acceptances", "operator", "accept", `{"day":8,"until":9,"deployment_id":"one","advisory_id":"B"}`, 201, "")
	client.check("/advisories/A/exploited", "publisher", "flag", `{"day":9,"since":0}`, 200, "")
	client.summary("?as_of=8&known=8", 8, 2, 1, 0, 1350)
	client.summary("?as_of=8", 8, 2, 1, 1, 13500)
	client.check("/deployments/one/scans", "inventory", "late", `{"day":7,"packages":[]}`, 200, "")
	client.summary("?as_of=8&known=8", 8, 2, 1, 0, 1350)
	client.summary("?as_of=8", 8, 2, 0, 1, 2700)
	client.check("/deployments/one/scans", "inventory", "remove", `{"day":8,"packages":[]}`, 200, "")
	client.summary("?as_of=8", 8, 0, 0, 0, 0)
	client.check("/_test/import", "", "", client.check("/_test/export", "", "", "", 200, ""), 204, "")
	client.summary("?as_of=8&known=8", 8, 2, 1, 0, 1350)
	client.summary("", 9, 0, 0, 0, 0)
}

func TestConcurrentColdSummaries(test *testing.T) {
	client := setup(test)
	client.release("lib", "1.9.0")
	client.check("/deployments/one/scans", "inventory", "init", scan, 200, "")
	for index := 0; index < 600; index++ {
		client.publish(fmt.Sprintf("A%03d", index), "lib", affected, 90+10*(index%2), 0)
	}
	for date := 1; date <= 179; date++ {
		client.check("/deployments/one/changes", "operator", fmt.Sprint(date), fmt.Sprintf(`{"day":%d,"criticality":3}`, date), 200, "")
		switch date {
		case 30:
			client.check("/acceptances", "operator", "accept", `{"day":30,"until":120,"deployment_id":"one","advisory_id":"A000"}`, 201, "")
		case 50:
			client.check("/advisories/A000/amendments", "publisher", "amend", `{"day":50,"severity":40}`, 200, "")
		case 100:
			client.check("/advisories/A001/withdrawal", "publisher", "withdraw", `{"day":100}`, 200, "")
		case 160:
			client.check("/advisories/A002/exploited", "publisher", "flag", `{"day":160,"since":1}`, 200, "")
		}
		if date%30 == 14 {
			client.check("/deployments/one/scans", "inventory", fmt.Sprint(date), fmt.Sprintf(`{"day":%d,"packages":[]}`, date-14), 200, "")
			client.check("/deployments/one/scans", "inventory", fmt.Sprint(date+1), strings.Replace(scan, ":0", fmt.Sprintf(":%d", date-13), 1), 200, "")
		}
	}
	view := client.api.fleet.newSummary(readTime{"62", "76"})
	if len(view.bands) != 2 || len(view.active) != 10 || len(view.rules) != 600 {
		test.Fatalf("expected two deadline bands and 600 distinct advisory bits, got %d bands, %d words and %d rules", len(view.bands), len(view.active), len(view.rules))
	}
	for _, offset := range []int{14, 0, 7} {
		var workers sync.WaitGroup
		start := make(chan struct{})
		for date := 62; date <= 111; date++ {
			workers.Add(1)
			go func() {
				defer workers.Done()
				known := date + offset
				opened := (known-14)/30*30 + 1
				want := map[string]int{"day": date, "open_exposures": 0, "exploited_open": 0, "overdue": 0, "risk": 0}
				if date >= opened {
					count, weight := 600, 300*(90+100)-90
					if date >= 100 {
						count--
						weight -= 100
					}
					want["open_exposures"] = count
					if date > opened+7 {
						want["overdue"] = count - 1
						weight *= 5
					}
					want["risk"] = 3 * weight
				}
				path := fmt.Sprintf("/summary?as_of=%d&known=%d", date, known)
				<-start
				status, body := client.call(path, "operator", "", "")
				expected, _ := json.Marshal(want)
				if status != 200 || body != string(expected) {
					test.Errorf("%s: wanted %s, got %d %s", path, expected, status, body)
				}
			}()
		}
		close(start)
		workers.Wait()
	}
	client.summary("?as_of=62&known=160", 62, 600, 0, 1, 3*(300*(90+100)-90+9*90))
}
