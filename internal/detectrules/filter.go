// SPDX-License-Identifier: AGPL-3.0-only

package detectrules

import (
	"regexp"
	"strconv"
	"strings"
)

// A betterleaks filter is an Expr program that discards a finding when it
// is true. scrim reads the disjuncts of its top-level `||` that have a
// request-body meaning:
//
//	entropy(finding["secret"]) <= N   (or <)  an entropy bound
//	matchesAny(finding["secret"|"match"|"line"], [`re`, ...])  an allowlist
//	containsAny(finding["secret"|"match"|"line"], ["s", ...])  an allowlist
//	matchesAny(attributes["path"], ...)  never true for a request: dropped
//
// Any other disjunct, or a program with `let` bindings, is dropped. A
// dropped disjunct discards fewer findings, so the rule can only match more;
// the rule is reported as partial.

var (
	entropyTerm = regexp.MustCompile(`^entropy\(\s*finding\["secret"\]\s*\)\s*<=?\s*([0-9]+(?:\.[0-9]+)?)$`)
	listTerm    = regexp.MustCompile(`(?s)^(matchesAny|containsAny)\(\s*(finding\["(secret|match|line)"\]|attributes\["path"\])\s*,\s*\[(.*)\]\s*\)$`)
	listItem    = regexp.MustCompile("(?s)`([^`]*)`|\"((?:[^\"\\\\]|\\\\.)*)\"")
)

// parseFilter returns the entropy bound, the allowlists and the disjuncts
// dropped from expr.
func parseFilter(expr string) (float64, []Allowlist, []string) {
	expr = stripComments(expr)
	if strings.Contains(expr, "let ") {
		return 0, nil, []string{"filter not expressible, dropped: " + short(expr)}
	}
	var (
		entropy float64
		lists   []Allowlist
		dropped []string
	)
	for _, term := range splitOr(unwrap(expr)) {
		term = unwrap(term)
		if m := entropyTerm.FindStringSubmatch(term); m != nil {
			if v, err := strconv.ParseFloat(m[1], 64); err == nil && v >= 0 && v <= 8 {
				entropy = max(entropy, v)
				continue
			}
		}
		if m := listTerm.FindStringSubmatch(term); m != nil {
			if m[2] == `attributes["path"]` {
				continue
			}
			a := Allowlist{Target: map[string]Target{"secret": TargetSecret, "match": TargetMatch, "line": TargetLine}[m[3]]}
			ok := true
			for _, it := range listItem.FindAllStringSubmatch(m[4], -1) {
				v := it[1]
				if it[1] == "" && it[2] != "" {
					uq, err := strconv.Unquote(`"` + it[2] + `"`)
					if err != nil {
						ok = false
						break
					}
					v = uq
				}
				if m[1] == "containsAny" {
					v = regexp.QuoteMeta(v)
				}
				if why := CheckRegex(v); why != "" {
					dropped = append(dropped, "filter regex dropped: "+why)
					continue
				}
				a.Regexes = append(a.Regexes, v)
			}
			if ok && len(a.Regexes) > 0 {
				lists = append(lists, a)
				continue
			}
			if ok {
				continue
			}
		}
		dropped = append(dropped, "filter term dropped: "+short(term))
	}
	return entropy, lists, dropped
}

func short(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 60 {
		return s[:57] + "..."
	}
	return s
}

// stripComments removes `//` comments outside strings.
func stripComments(s string) string {
	var b strings.Builder
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case quote != 0:
			if c == '\\' && quote == '"' && i+1 < len(s) {
				b.WriteByte(c)
				i++
				c = s[i]
			} else if c == quote {
				quote = 0
			}
		case c == '"' || c == '`':
			quote = c
		case c == '/' && i+1 < len(s) && s[i+1] == '/':
			for i < len(s) && s[i] != '\n' {
				i++
			}
			c = '\n'
		}
		b.WriteByte(c)
	}
	return b.String()
}

// splitOr splits at `||` outside brackets and strings.
func splitOr(s string) []string {
	var out []string
	depth, start := 0, 0
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case quote != 0:
			if c == '\\' && quote == '"' {
				i++
			} else if c == quote {
				quote = 0
			}
		case c == '"' || c == '`':
			quote = c
		case c == '(' || c == '[' || c == '{':
			depth++
		case c == ')' || c == ']' || c == '}':
			depth--
		case c == '|' && depth == 0 && i+1 < len(s) && s[i+1] == '|':
			out = append(out, strings.TrimSpace(s[start:i]))
			start = i + 2
			i++
		}
	}
	return append(out, strings.TrimSpace(s[start:]))
}

// unwrap removes parentheses around the whole of s.
func unwrap(s string) string {
	for {
		s = strings.TrimSpace(s)
		if len(s) < 2 || s[0] != '(' || s[len(s)-1] != ')' || !wraps(s) {
			return s
		}
		s = s[1 : len(s)-1]
	}
}

// wraps reports whether the parenthesis opening s closes at its end.
func wraps(s string) bool {
	depth := 0
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case quote != 0:
			if c == '\\' && quote == '"' {
				i++
			} else if c == quote {
				quote = 0
			}
		case c == '"' || c == '`':
			quote = c
		case c == '(':
			depth++
		case c == ')':
			depth--
			if depth == 0 && i != len(s)-1 {
				return false
			}
		}
	}
	return depth == 0
}
