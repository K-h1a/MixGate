package csvsec

import (
	"regexp"
	"strings"
)

var pureNumberRe = regexp.MustCompile(`^-?[0-9]+(\.[0-9]+)?$`)

func SanitizeCSVCell(val string) string {
	if val == "" {
		return ""
	}
	if pureNumberRe.MatchString(val) {
		return val
	}
	if isDangerousPrefix(val[0]) {
		return "'" + val
	}
	trimmed := strings.TrimLeftFunc(val, func(r rune) bool {
		return r <= 0x20
	})
	if trimmed != "" && isDangerousFormulaLead(trimmed[0]) {
		return "'" + val
	}
	return val
}

func isDangerousPrefix(b byte) bool {
	return b == '=' || b == '+' || b == '-' || b == '@' || b == '\t' || b == '\r'
}

func isDangerousFormulaLead(b byte) bool {
	return b == '=' || b == '+' || b == '-' || b == '@'
}
