package main

import (
	"bytes"
	"encoding/json"
	"io"
	"math/big"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

type object = map[string]any

var (
	idPattern      = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,64}$`)
	packagePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	versionPattern = regexp.MustCompile(`^(0|[1-9][0-9]{0,8})(\.(0|[1-9][0-9]{0,8})){2}$`)
)

func decode(data []byte) (object, bool) {
	if !utf8.Valid(data) {
		return nil, false
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var body object
	if decoder.Decode(&body) != nil || body == nil || decoder.Decode(new(any)) != io.EOF {
		return nil, false
	}
	return body, true
}

func fields(body object, names ...string) bool {
	if len(body) != len(names) {
		return false
	}
	for _, name := range names {
		if _, present := body[name]; !present {
			return false
		}
	}
	return true
}

func text(value any) string {
	str, _ := value.(string)
	return str
}

func integer(value any, low, high int) (int, bool) {
	number, ok := value.(json.Number)
	if !ok {
		return 0, false
	}
	parsed, err := strconv.Atoi(number.String())
	return parsed, err == nil && parsed >= low && parsed <= high
}

type day string

func (date day) MarshalJSON() ([]byte, error) {
	if date == "" {
		return []byte("null"), nil
	}
	return []byte(date), nil
}

func parseDay(value any) day {
	number, ok := value.(json.Number)
	if !ok || strings.ContainsAny(string(number), ".eE") {
		return ""
	}
	if number == "-0" {
		return "0"
	}
	if strings.HasPrefix(string(number), "-") {
		return ""
	}
	return day(number)
}

func (date day) before(other day) bool {
	return len(date) < len(other) || len(date) == len(other) && date < other
}

func (date day) add(delta int64) day {
	number, _ := new(big.Int).SetString(string(date), 10)
	return day(number.Add(number, big.NewInt(delta)).String())
}

func (date day) weekday() int {
	result := 0
	for _, digit := range date {
		result = (result*10 + int(digit-'0')) % 7
	}
	return result
}

type version [3]int

func parseVersion(value any) (version, bool) {
	var parsed version
	str := text(value)
	if !versionPattern.MatchString(str) {
		return parsed, false
	}
	for index, part := range strings.Split(str, ".") {
		parsed[index], _ = strconv.Atoi(part)
	}
	return parsed, true
}

func (ver version) less(other version) bool {
	for index, part := range ver {
		if part != other[index] {
			return part < other[index]
		}
	}
	return false
}

type interval struct {
	start, end version
}

func parseRanges(value any) ([]interval, bool) {
	items, ok := value.([]any)
	if !ok || len(items) < 1 || len(items) > 10 {
		return nil, false
	}
	var ranges []interval
	for _, item := range items {
		pair, _ := item.(object)
		if !fields(pair, "introduced", "fixed") {
			return nil, false
		}
		start, startOK := parseVersion(pair["introduced"])
		end, endOK := parseVersion(pair["fixed"])
		if !startOK && pair["introduced"] != nil || !endOK && pair["fixed"] != nil {
			return nil, false
		}
		if startOK && endOK && !start.less(end) {
			return nil, false
		}
		if !endOK {
			end[0] = 1000000000
		}
		ranges = append(ranges, interval{start, end})
	}
	sort.Slice(ranges, func(left, right int) bool { return ranges[left].start.less(ranges[right].start) })
	merged := ranges[:0]
	for _, span := range ranges {
		if len(merged) == 0 || merged[len(merged)-1].end.less(span.start) {
			merged = append(merged, span)
		} else if tail := &merged[len(merged)-1]; tail.end.less(span.end) {
			tail.end = span.end
		}
	}
	return merged, true
}

func parseWindows(value any) ([]int, bool) {
	items, ok := value.([]any)
	if !ok || len(items) == 0 || len(items) > 7 {
		return nil, false
	}
	var seen [7]bool
	var windows []int
	for _, item := range items {
		weekday, valid := integer(item, 0, 6)
		if !valid || seen[weekday] {
			return nil, false
		}
		seen[weekday] = true
		windows = append(windows, weekday)
	}
	return windows, true
}

type command struct {
	operation, id, pkg, target, token string
	date                              day
	ver                               version
	packages                          map[string]version
	criticality, slots                int
	windows                           []int
	advisory                          *advisory
	body                              object
}

func validate(operation, id string, body object) (*command, bool) {
	cmd := &command{operation: operation, id: id, date: parseDay(body["day"]), body: body, pkg: text(body["package"])}
	if cmd.date == "" {
		return nil, false
	}
	switch operation {
	case "releases":
		ver, ok := parseVersion(body["version"])
		cmd.ver = ver
		return cmd, ok && fields(body, "day", "package", "version") && packagePattern.MatchString(cmd.pkg)
	case "advisories":
		severity, severityOK := integer(body["severity"], 0, 100)
		_, likelihoodOK := integer(body["likelihood"], 0, 1000)
		ranges, rangesOK := parseRanges(body["ranges"])
		cmd.id = text(body["advisory_id"])
		cmd.advisory = &advisory{ID: cmd.id, Package: cmd.pkg, Severity: severity, Likelihood: body["likelihood"], Published: cmd.date, Ranges: body["ranges"], spans: ranges}
		return cmd, fields(body, "day", "advisory_id", "package", "ranges", "severity", "likelihood") &&
			severityOK && likelihoodOK && rangesOK && idPattern.MatchString(cmd.id) && packagePattern.MatchString(cmd.pkg)
	case "exploited":
		return cmd, fields(body, "day")
	case "scans":
		items, ok := body["packages"].([]any)
		if !ok || !fields(body, "day", "packages") {
			return nil, false
		}
		cmd.packages = make(map[string]version, len(items))
		for _, item := range items {
			pair, _ := item.(object)
			pkg := text(pair["package"])
			ver, valid := parseVersion(pair["version"])
			_, duplicate := cmd.packages[pkg]
			if !valid || !fields(pair, "package", "version") || !packagePattern.MatchString(pkg) || duplicate {
				return nil, false
			}
			cmd.packages[pkg] = ver
		}
		return cmd, true
	case "changes":
		if !fields(body, "day", "windows") && !fields(body, "day", "criticality") && !fields(body, "day", "windows", "criticality") {
			return nil, false
		}
		if raw, found := body["criticality"]; found {
			priority, valid := integer(raw, 1, 5)
			if !valid {
				return nil, false
			}
			cmd.criticality = priority
		}
		if raw, found := body["windows"]; found {
			windows, valid := parseWindows(raw)
			cmd.windows = windows
			return cmd, valid
		}
		return cmd, true
	case "tokens":
		cmd.token = text(body["token"])
		if cmd.token == "" {
			return nil, false
		}
		if fields(body, "role", "day", "token") {
			cmd.target = text(body["role"])
			return cmd, cmd.target == "feed" || cmd.target == "scanner"
		}
		team := text(body["team_id"])
		cmd.target = "team/" + team
		return cmd, fields(body, "team_id", "day", "token") && idPattern.MatchString(team)
	case "plans":
		slots, valid := integer(body["slots"], 0, 1000)
		cmd.slots = slots
		return cmd, valid && fields(body, "day", "slots")
	}
	return nil, false
}
