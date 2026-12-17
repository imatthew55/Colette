package main

import (
	"regexp"
	"strings"
)

type packageID struct {
	Ecosystem string `json:"ecosystem,omitempty"`
	Package   string `json:"package"`
}

func (pkg packageID) less(other packageID) bool {
	return pkg.Ecosystem < other.Ecosystem || pkg.Ecosystem == other.Ecosystem && pkg.Package < other.Package
}

func validEcosystem(name string) bool {
	return name == "plain" || name == "wren" || name == "heron" || name == "crane"
}

func readPackage(body object, legacy bool, names ...string) (packageID, bool) {
	pkg := packageID{"plain", text(body["package"])}
	if raw, found := body["ecosystem"]; found {
		pkg.Ecosystem = text(raw)
		if legacy || !validEcosystem(pkg.Ecosystem) {
			return packageID{}, false
		}
		names = append(names, "ecosystem")
	}
	return pkg, packagePattern.MatchString(pkg.Package) && fields(body, names...)
}

type version string

func (ver version) less(other version) bool { return ver < other }

const number = `(?:0|[1-9][0-9]{0,8})`
const identifiers = `[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*`

var (
	wrenPattern  = regexp.MustCompile(`^(` + number + `\.` + number + `\.` + number + `)(?:-(` + identifiers + `))?(?:\+` + identifiers + `)?$`)
	heronPattern = regexp.MustCompile(`^(?:(` + number + `)!)?(` + number + `(?:\.` + number + `){0,4})(?:(a|b|rc|\.dev|\.post)(` + number + `))?$`)
	cranePattern = regexp.MustCompile(`^(?:(` + number + `):)?([0-9][A-Za-z0-9.+~]*)(?:-([A-Za-z0-9.+~]+))?$`)
	suffixOrder  = map[string]byte{".dev": 1, "a": 2, "b": 3, "rc": 4, "": 5, ".post": 6}
)

func padded(digits string) string { return "000000000"[len(digits):] + digits }

func digit(char byte) bool { return char >= '0' && char <= '9' }

func cranePart(part string, key *strings.Builder) bool {
	for len(part) > 0 {
		for len(part) > 0 && !digit(part[0]) {
			switch part[0] {
			case '~':
				key.WriteByte(1)
			case '.':
				key.WriteByte('{')
			case '+':
				key.WriteByte('|')
			default:
				key.WriteByte(part[0])
			}
			part = part[1:]
		}
		key.WriteByte(2)
		length := 0
		for length < len(part) && digit(part[length]) {
			length++
		}
		if length > 9 {
			return false
		}
		key.WriteString(padded(part[:length]))
		part = part[length:]
	}
	key.WriteByte(2)
	return true
}

func parseVersion(ecosystem string, value any) (version, bool) {
	raw := text(value)
	if len(raw) == 0 || len(raw) > 64 {
		return "", false
	}
	var key strings.Builder
	switch ecosystem {
	case "plain", "wren":
		core, pre := raw, ""
		if ecosystem == "plain" {
			if !versionPattern.MatchString(raw) {
				return "", false
			}
		} else {
			match := wrenPattern.FindStringSubmatch(raw)
			if match == nil {
				return "", false
			}
			core, pre = match[1], match[2]
		}
		for _, part := range strings.Split(core, ".") {
			key.WriteString(padded(part))
		}
		if pre == "" {
			key.WriteByte(3)
		} else {
			for _, part := range strings.Split(pre, ".") {
				if strings.Trim(part, "0123456789") == "" {
					if len(part) > 9 || len(part) > 1 && part[0] == '0' {
						return "", false
					}
					key.WriteByte(2)
					key.WriteString(padded(part))
				} else {
					key.WriteByte(1)
					key.WriteString(part)
					key.WriteByte(0)
				}
			}
		}
	case "heron":
		match := heronPattern.FindStringSubmatch(raw)
		if match == nil {
			return "", false
		}
		key.WriteString(padded(match[1]))
		var release [5]string
		copy(release[:], strings.Split(match[2], "."))
		for _, part := range release {
			key.WriteString(padded(part))
		}
		key.WriteByte(suffixOrder[match[3]])
		key.WriteString(padded(match[4]))
	case "crane":
		match := cranePattern.FindStringSubmatch(raw)
		if match == nil {
			return "", false
		}
		key.WriteString(padded(match[1]))
		if match[3] == "" {
			match[3] = "0"
		}
		if !cranePart(match[2], &key) || !cranePart(match[3], &key) {
			return "", false
		}
	default:
		return "", false
	}
	return version(key.String()), true
}
