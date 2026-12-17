package main

import (
	"encoding/json"
	"net/url"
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
	Ranges                      any `json:"ranges"`
	Severity                    int `json:"severity"`
	Likelihood                  any `json:"likelihood"`
	Published                   day `json:"published_day"`
	Exploited                   day `json:"exploited_day"`
	amended, withdrawn, flagged day
	edits                       []advisoryEdit
	spans                       []interval
	transitions                 map[deadlineKey]*transition
}

func (adv *advisory) affects(ver version) bool {
	return covered(adv.spans, ver)
}

func covered(spans []interval, ver version) bool {
	for _, span := range spans {
		if !ver.less(span.start) && ver.less(span.end) {
			return true
		}
	}
	return false
}

type deadlineKey struct {
	date     day
	severity int
}

func fixDelay(severity int) int64 {
	switch {
	case severity >= 90:
		return 7
	case severity >= 70:
		return 30
	case severity >= 40:
		return 90
	}
	return 180
}

func (adv *advisory) transition(date day, severity int) *transition {
	key := deadlineKey{date, severity}
	if stamp := adv.transitions[key]; stamp != nil {
		return stamp
	}
	if adv.transitions == nil {
		adv.transitions = make(map[deadlineKey]*transition)
	}
	stamp := &transition{date, date.add(fixDelay(severity)), severity}
	adv.transitions[key] = stamp
	return stamp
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
	key     version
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

type inventory struct {
	ID          string      `json:"deployment_id"`
	Team        string      `json:"team_id"`
	Criticality int         `json:"criticality"`
	Windows     []int       `json:"windows"`
	Packages    []installed `json:"packages"`
	LastScan    day         `json:"last_scan_day"`
}

type deployment struct {
	inventory
	running     map[packageID]version
	freezes     []freeze
	open        map[string]exposure
	history     []revision
	scans       []scanMoment
	acceptances map[string][]freeze
	lives       map[string]*lifecycle
	ordered     []*lifecycle
	unsorted    bool
}

func (dep *deployment) lifecycle(adv *advisory) *lifecycle {
	life := dep.lives[adv.ID]
	if life == nil {
		life = &lifecycle{adv: adv}
		dep.lives[adv.ID] = life
		dep.ordered = append(dep.ordered, life)
		dep.unsorted = true
	}
	return life
}

func (dep *deployment) refresh(adv *advisory, date day) {
	ver, present := dep.running[adv.packageID]
	current, open := dep.open[adv.ID]
	if affected := present && adv.affects(ver); affected != open {
		stamp := adv.transition(date, adv.Severity)
		if affected {
			dep.open[adv.ID] = exposure{adv, date, stamp.deadline}
		} else {
			delete(dep.open, adv.ID)
		}
		life := dep.lifecycle(adv)
		life.changes = append(life.changes, stamp)
	} else if open && adv.amended != "" {
		current.deadline = adv.transition(current.opened, adv.Severity).deadline
		dep.open[adv.ID] = current
	}
}

type state struct {
	generation      int
	floor           day
	knownFloor      day
	requirements    map[packageID]map[version][]requirement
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
	summaries       map[readTime]response
	coverageBatch   map[coverageStep]int
}

func newState() *state {
	return &state{
		generation: 4, floor: "0", knownFloor: "0", requirements: map[packageID]map[version][]requirement{}, summaries: map[readTime]response{},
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
		initial := inventory{ID: id, Team: team, Criticality: priority, Windows: windows, Packages: []installed{}}
		fleet.deps[id] = &deployment{inventory: initial, open: map[string]exposure{}, lives: map[string]*lifecycle{}}
		fleet.deps[id].save("0")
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
		packages = append(packages, installed{fleet.record(pkg), cmd.spelling[pkg], ver})
	}
	sort.Slice(packages, func(left, right int) bool { return packages[left].packageID.less(packages[right].packageID) })
	clear(fleet.coverageBatch)
	known := cmd.date
	late := cmd.date.before(fleet.today)
	if late {
		known = fleet.today
	}
	index := dep.scanEnd(cmd.date)
	var previous map[packageID]version
	if index > 0 {
		previous = dep.scans[index-1].running
	}
	dep.scans = append(dep.scans, scanMoment{})
	copy(dep.scans[index+1:], dep.scans[index:])
	dep.scans[index] = scanMoment{moment{cmd.date, len(fleet.retries)}, known, known, packages, cmd.packages}
	for later := index + 1; later < len(dep.scans); later++ {
		dep.scans[later].prefixKnown = known
	}
	if index == len(dep.scans)-1 {
		dep.running, dep.LastScan, dep.Packages = cmd.packages, cmd.date, packages
	}
	refresh := func(pkg packageID) {
		for _, adv := range fleet.byPackage[pkg] {
			if late {
				dep.repair(adv, index)
			} else {
				dep.refresh(adv, cmd.date)
			}
		}
	}
	for pkg, old := range previous {
		if current, present := cmd.packages[pkg]; !present || current != old {
			refresh(pkg)
		}
	}
	for pkg := range cmd.packages {
		if _, present := previous[pkg]; !present {
			refresh(pkg)
		}
	}
	return answer(200, object{"deployment": dep})
}

func (fleet *state) record(pkg packageID) packageID {
	if fleet.generation == 1 {
		pkg.Ecosystem = ""
	}
	return pkg
}

func (fleet *state) advisoryResponse(status int, adv advisory) response {
	adv.packageID = fleet.record(adv.packageID)
	if fleet.generation >= 4 {
		return answer(status, object{"advisory": struct {
			advisory
			Amended   day `json:"amended_day"`
			Withdrawn day `json:"withdrawn_day"`
		}{adv, adv.amended, adv.withdrawn}})
	}
	return answer(status, object{"advisory": adv})
}

func (fleet *state) mutate(cmd *command, caller string) response {
	if cmd.date.before(fleet.today) && (cmd.operation != "scans" || fleet.generation < 4 || cmd.date.before(fleet.knownFloor) || cmd.date.add(14).before(fleet.today)) {
		return failure(409, "stale_time")
	}
	switch cmd.operation {
	case "acceptances":
		dep := fleet.deps[cmd.id]
		if !dep.visible(caller) {
			return notFound
		}
		if _, exposed := dep.open[cmd.target]; !exposed {
			return failure(409, "not_exposed")
		}
		if dep.acceptances == nil {
			dep.acceptances = map[string][]freeze{}
		}
		periods := dep.acceptances[cmd.target]
		if len(periods) == 0 || periods[len(periods)-1].until.before(cmd.frozen.until) {
			dep.acceptances[cmd.target] = append(periods, cmd.frozen)
		}
		return answer(201, object{"acceptance": object{"deployment_id": cmd.id, "advisory_id": cmd.target, "from": cmd.date, "until": cmd.frozen.until}})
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
		if fleet.generation >= 2 {
			cmd.body["ecosystem"] = cmd.pkg.Ecosystem
		}
		if fleet.generation >= 3 && cmd.body["requires"] == nil {
			cmd.body["requires"] = []any{}
		}
		if len(cmd.requires) > 0 {
			if fleet.requirements[cmd.pkg] == nil {
				fleet.requirements[cmd.pkg] = map[version][]requirement{}
			}
			fleet.requirements[cmd.pkg][cmd.ver] = cmd.requires
		}
		return answer(201, object{"release": cmd.body})
	case "advisories":
		if fleet.advisories[cmd.id] != nil {
			return failure(409, "already_exists")
		}
		fleet.advisories[cmd.id] = cmd.advisory
		fleet.recordEdit(cmd.advisory, cmd.date)
		fleet.byPackage[cmd.pkg] = append(fleet.byPackage[cmd.pkg], cmd.advisory)
		for _, dep := range fleet.deps {
			dep.refresh(cmd.advisory, cmd.date)
		}
		return fleet.advisoryResponse(201, *cmd.advisory)
	case "amendments", "withdrawal", "exploited":
		adv := fleet.advisories[cmd.id]
		if adv.withdrawn != "" {
			return failure(409, "withdrawn")
		}
		if cmd.operation == "exploited" {
			if adv.Exploited != "" {
				return failure(409, "already_exploited")
			}
			if cmd.since.before(adv.Published) {
				return failure(409, "before_publication")
			}
			adv.Exploited, adv.flagged = cmd.since, cmd.date
			return fleet.advisoryResponse(200, *adv)
		}
		if cmd.operation == "withdrawal" {
			adv.withdrawn, adv.spans = cmd.date, nil
		} else {
			adv.amended = cmd.date
			if cmd.spans != nil {
				adv.Ranges, adv.spans = cmd.body["ranges"], cmd.spans
			}
			if _, exists := cmd.body["severity"]; exists {
				adv.Severity = cmd.severity
			}
		}
		fleet.recordEdit(adv, cmd.date)
		for _, dep := range fleet.deps {
			dep.refresh(adv, cmd.date)
		}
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
		dep.save(cmd.date)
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

func (fleet *state) totals(view readTime) response {
	if cached, ok := fleet.summaries[view]; ok {
		return cached
	}
	groups := fleet.summaryGroups(view)
	var count, overdue, exploited, risk int
	for _, dep := range fleet.deps {
		criticality := dep.at(view).Criticality
		timeline := dep.timeline(view)
		for _, group := range groups {
			life := dep.lives[group.representative]
			if life == nil {
				continue
			}
			opened := timeline.exposure(life)
			if opened == nil {
				continue
			}
			count += group.count
			exploited += group.exploited
			weight := group.weight * criticality
			if opened.deadline.before(view.date) {
				overdue += group.count
				weight *= 5
			}
			risk += weight
		}
		for id := range dep.acceptances {
			if dep.acceptedUntil(id, view.date) == "" {
				continue
			}
			life := dep.lives[id]
			opened := timeline.exposure(life)
			if opened == nil {
				continue
			}
			weight := opened.severity * criticality
			if opened.deadline.before(view.date) {
				overdue--
				weight *= 5
			}
			if life.adv.exploitedAt(view) {
				weight *= 10
			}
			risk -= weight
		}
	}
	if len(fleet.summaries) >= 256 {
		clear(fleet.summaries)
	}
	fleet.summaries[view] = answer(200, object{"day": view.date, "open_exposures": count, "overdue": overdue, "exploited_open": exploited, "risk": risk})
	return fleet.summaries[view]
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
	view, valid := fleet.readTime(query, true)
	if !valid {
		return invalid
	}
	items := make([]object, 0, limit)
	for _, id := range fleet.ordered {
		dep := fleet.deps[id]
		if id < afterDep || filter != "" && id != filter || !dep.visible(caller) {
			continue
		}
		if dep.unsorted {
			sort.Slice(dep.ordered, func(left, right int) bool { return dep.ordered[left].adv.ID < dep.ordered[right].adv.ID })
			dep.unsorted = false
		}
		var sources map[packageID]*origin
		timeline := dep.timeline(view)
		for _, life := range dep.ordered {
			advID := life.adv.ID
			if id == afterDep && advID <= afterAdv {
				continue
			}
			pkg := life.adv.packageID
			if ecosystem != "" && pkg.Ecosystem != ecosystem {
				continue
			}
			opened := timeline.exposure(life)
			if opened == nil {
				continue
			}
			if len(items) == limit {
				return answer(200, object{"exposures": items, "has_more": true})
			}
			if sources == nil {
				sources = fleet.origins(dep.at(view))
			}
			deadline := opened.deadline
			accepted := dep.acceptedUntil(advID, view.date)
			items = append(items, object{"deployment_id": id, "advisory_id": advID, "ecosystem": pkg.Ecosystem, "package": pkg.Package,
				"version": sources[pkg].version, "via": sources[pkg].via, "opened_day": opened.date, "fix_by": deadline,
				"accepted_until": accepted, "exploited": life.adv.exploitedAt(view), "overdue": accepted == "" && deadline.before(view.date)})
		}
	}
	return answer(200, object{"exposures": items, "has_more": false})
}
