package main

import (
	"encoding/json"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
)

type response struct {
	status int
	body   []byte
}

func answer(status int, value any) response {
	encoded, err := json.Marshal(value)
	if err != nil {
		panic(err)
	}
	return response{status, encoded}
}

func failure(status int, code string) response {
	return answer(status, object{"error": object{"code": code, "message": strings.ReplaceAll(code, "_", " ")}})
}

var (
	invalid  = failure(422, "validation_failed")
	notFound = failure(404, "not_found")
)

type advisory struct {
	ID string `json:"advisory_id"`
	packageID
	Ranges     any `json:"ranges"`
	Severity   int `json:"severity"`
	Likelihood any `json:"likelihood"`
	Published  day `json:"published_day"`
	Exploited  day `json:"exploited_day"`
	spans      []interval
}

func (adv *advisory) affects(ver version) bool {
	for _, span := range adv.spans {
		if !ver.less(span.start) && ver.less(span.end) {
			return true
		}
	}
	return false
}

func (adv *advisory) deadline(opened day) day {
	switch {
	case adv.Severity >= 90:
		return opened.add(7)
	case adv.Severity >= 70:
		return opened.add(30)
	case adv.Severity >= 40:
		return opened.add(90)
	default:
		return opened.add(180)
	}
}

func (adv *advisory) weight() int {
	if adv.Exploited != "" {
		return adv.Severity * 10
	}
	return adv.Severity
}

type exposure struct {
	adv              *advisory
	opened, deadline day
}

type installed struct {
	packageID
	Version string `json:"version"`
}

type freeze struct{ from, until day }

func (dep *deployment) frozen(date day) bool {
	for _, span := range dep.freezes {
		if !date.before(span.from) && !span.until.before(date) {
			return true
		}
	}
	return false
}

type deployment struct {
	ID          string      `json:"deployment_id"`
	Team        string      `json:"team_id"`
	Criticality int         `json:"criticality"`
	Windows     []int       `json:"windows"`
	Packages    []installed `json:"packages"`
	LastScan    day         `json:"last_scan_day"`
	running     map[packageID]version
	spelling    map[packageID]string
	freezes     []freeze
	open        map[string]exposure
	ordered     []string
}

func (dep *deployment) refresh(adv *advisory, date day) {
	ver, present := dep.running[adv.packageID]
	_, open := dep.open[adv.ID]
	if affected := present && adv.affects(ver); affected != open {
		if affected {
			dep.open[adv.ID] = exposure{adv, date, adv.deadline(date)}
		} else {
			delete(dep.open, adv.ID)
		}
		dep.ordered = nil
	}
}

type state struct {
	legacy          bool
	today           day
	tokens, callers map[string]string
	used            map[string]bool
	deps            map[string]*deployment
	ordered         []string
	releases        map[packageID]map[version]string
	yanked          map[packageID]map[version]bool
	advisories      map[string]*advisory
	byPackage       map[packageID][]*advisory
	planned         map[day]bool
	retries         map[retryKey]receipt
	summary         response
}

func newState() *state {
	return &state{
		today: "0", tokens: map[string]string{}, callers: map[string]string{}, used: map[string]bool{},
		deps: map[string]*deployment{}, releases: map[packageID]map[version]string{}, advisories: map[string]*advisory{},
		byPackage: map[packageID][]*advisory{}, planned: map[day]bool{}, retries: map[retryKey]receipt{}, yanked: map[packageID]map[version]bool{},
	}
}

func (fleet *state) assign(caller, token string) bool {
	if token == "" || fleet.used[token] {
		return false
	}
	delete(fleet.tokens, fleet.callers[caller])
	fleet.used[token] = true
	fleet.tokens[token] = caller
	fleet.callers[caller] = token
	return true
}

func reset(body object) (*state, bool) {
	if !fields(body, "teams", "deployments", "feed_token", "scanner_token", "ops_token") {
		return nil, false
	}
	teams, teamOK := body["teams"].([]any)
	deployments, depOK := body["deployments"].([]any)
	if !teamOK || !depOK {
		return nil, false
	}
	fleet := newState()
	for _, role := range []string{"feed", "scanner", "ops"} {
		if !fleet.assign(role, text(body[role+"_token"])) {
			return nil, false
		}
	}
	for _, item := range teams {
		team, _ := item.(object)
		id := text(team["team_id"])
		caller := "team/" + id
		if !fields(team, "team_id", "token") || !idPattern.MatchString(id) || fleet.callers[caller] != "" || !fleet.assign(caller, text(team["token"])) {
			return nil, false
		}
	}
	for _, item := range deployments {
		entry, _ := item.(object)
		id, team := text(entry["deployment_id"]), text(entry["team_id"])
		priority, priorityOK := integer(entry["criticality"], 1, 5)
		windows, windowsOK := parseWindows(entry["windows"])
		if !fields(entry, "deployment_id", "team_id", "criticality", "windows") || !idPattern.MatchString(id) ||
			fleet.deps[id] != nil || fleet.callers["team/"+team] == "" || !priorityOK || !windowsOK {
			return nil, false
		}
		fleet.deps[id] = &deployment{ID: id, Team: team, Criticality: priority, Windows: windows, Packages: []installed{}, open: map[string]exposure{}}
		fleet.ordered = append(fleet.ordered, id)
	}
	sort.Strings(fleet.ordered)
	return fleet, true
}

func (fleet *state) scan(dep *deployment, cmd *command) response {
	packages := make([]installed, 0, len(cmd.packages))
	for pkg, ver := range cmd.packages {
		_, found := fleet.releases[pkg][ver]
		if !found {
			return failure(409, "unknown_release")
		}
		packages = append(packages, installed{fleet.record(pkg), cmd.spelling[pkg]})
	}
	sort.Slice(packages, func(left, right int) bool { return packages[left].packageID.less(packages[right].packageID) })
	previous := dep.running
	dep.spelling = cmd.spelling
	dep.running, dep.LastScan, dep.Packages = cmd.packages, cmd.date, packages
	for pkg, old := range previous {
		if current, present := dep.running[pkg]; !present || current != old {
			for _, adv := range fleet.byPackage[pkg] {
				dep.refresh(adv, cmd.date)
			}
		}
	}
	for pkg := range dep.running {
		if _, present := previous[pkg]; !present {
			for _, adv := range fleet.byPackage[pkg] {
				dep.refresh(adv, cmd.date)
			}
		}
	}
	return answer(200, object{"deployment": dep})
}

func (fleet *state) record(pkg packageID) packageID {
	if fleet.legacy {
		pkg.Ecosystem = ""
	}
	return pkg
}

func (fleet *state) advisoryResponse(status int, adv advisory) response {
	adv.packageID = fleet.record(adv.packageID)
	return answer(status, object{"advisory": adv})
}

func (fleet *state) mutate(cmd *command, caller string) response {
	if cmd.date.before(fleet.today) {
		return failure(409, "stale_time")
	}
	switch cmd.operation {
	case "freezes":
		dep := fleet.deps[cmd.id]
		if !dep.visible(caller) {
			return notFound
		}
		dep.freezes = append(dep.freezes, cmd.frozen)
		return answer(201, object{"freeze": cmd.body})
	case "yanks":
		name, exists := fleet.releases[cmd.pkg][cmd.ver]
		if !exists {
			return failure(409, "unknown_release")
		}
		if fleet.yanked[cmd.pkg][cmd.ver] {
			return failure(409, "already_yanked")
		}
		if fleet.yanked[cmd.pkg] == nil {
			fleet.yanked[cmd.pkg] = map[version]bool{}
		}
		fleet.yanked[cmd.pkg][cmd.ver] = true
		cmd.body["ecosystem"], cmd.body["version"] = cmd.pkg.Ecosystem, name
		return answer(200, object{"yank": cmd.body})
	case "releases":
		if fleet.releases[cmd.pkg] == nil {
			fleet.releases[cmd.pkg] = map[version]string{}
		}
		if _, exists := fleet.releases[cmd.pkg][cmd.ver]; exists {
			return failure(409, "already_released")
		}
		fleet.releases[cmd.pkg][cmd.ver] = text(cmd.body["version"])
		if !fleet.legacy {
			cmd.body["ecosystem"] = cmd.pkg.Ecosystem
		}
		return answer(201, object{"release": cmd.body})
	case "advisories":
		if fleet.advisories[cmd.id] != nil {
			return failure(409, "already_exists")
		}
		fleet.advisories[cmd.id] = cmd.advisory
		fleet.byPackage[cmd.pkg] = append(fleet.byPackage[cmd.pkg], cmd.advisory)
		for _, dep := range fleet.deps {
			dep.refresh(cmd.advisory, cmd.date)
		}
		return fleet.advisoryResponse(201, *cmd.advisory)
	case "exploited":
		adv := fleet.advisories[cmd.id]
		if adv.Exploited != "" {
			return failure(409, "already_exploited")
		}
		adv.Exploited = cmd.date
		return fleet.advisoryResponse(200, *adv)
	case "scans":
		return fleet.scan(fleet.deps[cmd.id], cmd)
	case "changes":
		dep := fleet.deps[cmd.id]
		if cmd.criticality != 0 {
			dep.Criticality = cmd.criticality
		}
		if cmd.windows != nil {
			dep.Windows = cmd.windows
		}
		return answer(200, object{"deployment": dep})
	case "tokens":
		if fleet.callers[cmd.target] == "" {
			return notFound
		}
		if !fleet.assign(cmd.target, cmd.token) {
			return failure(409, "token_taken")
		}
		delete(cmd.body, "token")
		return answer(200, object{"token": cmd.body})
	case "plans":
		if fleet.planned[cmd.date] {
			return failure(409, "already_planned")
		}
		fleet.planned[cmd.date] = true
		upgrades := fleet.plan(cmd.date, cmd.slots)
		return answer(201, object{"plan": object{"day": cmd.date, "slots": cmd.slots, "upgrades": upgrades}})
	}
	panic("invalid command")
}

func (fleet *state) totals() response {
	if fleet.summary.status != 0 {
		return fleet.summary
	}
	var count, overdue, exploited, risk int
	for _, dep := range fleet.deps {
		for _, current := range dep.open {
			count++
			weight := current.adv.weight() * dep.Criticality
			if current.deadline.before(fleet.today) {
				overdue++
				weight *= 5
			}
			if current.adv.Exploited != "" {
				exploited++
			}
			risk += weight
		}
	}
	fleet.summary = answer(200, object{"day": fleet.today, "open_exposures": count, "overdue": overdue, "exploited_open": exploited, "risk": risk})
	return fleet.summary
}

func (dep *deployment) visible(caller string) bool {
	return dep != nil && (!strings.HasPrefix(caller, "team/") || caller == "team/"+dep.Team)
}

func (fleet *state) exposures(caller string, query url.Values) response {
	filter := query.Get("deployment_id")
	if query.Has("deployment_id") && !fleet.deps[filter].visible(caller) {
		return notFound
	}
	ecosystem := query.Get("ecosystem")
	if query.Has("ecosystem") && (!validEcosystem(ecosystem) || len(query["ecosystem"]) != 1) {
		return invalid
	}
	limit := 100
	if query.Has("limit") {
		parsed, err := strconv.Atoi(query.Get("limit"))
		if err != nil || parsed < 1 || parsed > 500 {
			return invalid
		}
		limit = parsed
	}
	var afterDep, afterAdv string
	if query.Has("after") {
		afterDep, afterAdv, _ = strings.Cut(query.Get("after"), "/")
		if !idPattern.MatchString(afterDep) || !idPattern.MatchString(afterAdv) {
			return invalid
		}
	}
	items := make([]object, 0, limit)
	for _, id := range fleet.ordered {
		dep := fleet.deps[id]
		if id < afterDep || filter != "" && id != filter || !dep.visible(caller) {
			continue
		}
		if dep.ordered == nil && len(dep.open) > 0 {
			for advID := range dep.open {
				dep.ordered = append(dep.ordered, advID)
			}
			slices.Sort(dep.ordered)
		}
		for _, advID := range dep.ordered {
			if id == afterDep && advID <= afterAdv {
				continue
			}
			current := dep.open[advID]
			pkg := current.adv.packageID
			if ecosystem != "" && pkg.Ecosystem != ecosystem {
				continue
			}
			if len(items) == limit {
				return answer(200, object{"exposures": items, "has_more": true})
			}
			items = append(items, object{"deployment_id": id, "advisory_id": advID, "ecosystem": pkg.Ecosystem, "package": pkg.Package,
				"version": dep.spelling[pkg], "opened_day": current.opened, "fix_by": current.deadline,
				"exploited": current.adv.Exploited != "", "overdue": current.deadline.before(fleet.today)})
		}
	}
	return answer(200, object{"exposures": items, "has_more": false})
}
