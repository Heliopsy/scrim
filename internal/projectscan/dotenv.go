// SPDX-License-Identifier: AGPL-3.0-only

package projectscan

import (
	"bytes"
	"path"
	"regexp"
	"strings"
)

// The dotenv reader (openspec/changes/archive/2026-12-14-project-overlay, design.md "Dotenv
// readings"). Dotenv files have no standard, and the parsers in use (Node
// dotenv, python-dotenv, godotenv, docker compose's env_file) disagree at
// the edges. Wherever they do, this reader takes the reading under which the
// longest span is a value, so that replacing that span leaves no part of the
// value under any reading; and where no reading is safe it reports the file
// unparsed, so the session hides it instead of showing a copy.
//
//   - An optional UTF-8 byte order mark; LF or CRLF line endings.
//   - Blank lines and lines starting with # are comments.
//   - `[export] KEY=VALUE`, spaces allowed around `=`; `KEY: VALUE` too, as
//     godotenv reads it. KEY is letters, digits, `_`, `.` and `-`, not
//     starting with a digit. A line with only a key (`KEY`, `export KEY`)
//     sets nothing and is skipped.
//   - A value in double quotes, single quotes or backticks ends at the
//     matching unescaped quote, on the same line or a later one. After it,
//     only spaces and a # comment may follow on that line.
//   - An unquoted value runs to the end of the line, or to a # preceded by a
//     space or tab (a comment), with trailing spaces dropped. Node dotenv
//     ends it at any #; the longer span covers that reading too.
//
// A one-line quoted value the parsers read differently (text after the
// closing quote, `\'` inside single quotes, which python-dotenv reads as an
// escaped quote and Node dotenv as the end of the value) is taken whole, to
// the end of the line: Node dotenv's unquoted reading, the longest span.
//
// Reported unparsed: any other line, a quote that never closes, and a
// value spanning lines that the parsers read differently.
var dotenvKey = regexp.MustCompile(`^[ \t]*(?:export[ \t]+)?([A-Za-z_][A-Za-z0-9_.\-]*)[ \t]*`)

const bom = "\xef\xbb\xbf"

// scanDotenv returns the findings and URL hosts of a dotenv file, or why it
// cannot be read confidently.
func scanDotenv(b []byte, rel string, o Options, allKeys bool) ([]Finding, []URLHost, string) {
	var fs findingSet
	var urls []URLHost
	fail := func(n int, why string) ([]Finding, []URLHost, string) {
		for _, f := range fs.out {
			f.Value.Wipe()
		}
		return nil, nil, "line " + itoa(n) + ": " + why
	}
	// A direnv .envrc is shell: lines that are no assignment are commands
	// (use flake, PATH_add bin, source_env), read for NAME=VALUE words.
	shell := strings.HasSuffix(strings.ToLower(path.Base(rel)), ".envrc")
	pos, n := 0, 0
	var allKeysHere bool
	if bytes.HasPrefix(b, []byte(bom)) {
		pos = len(bom)
	}
	for pos < len(b) {
		n++
		ls := pos
		le := len(b)
		if i := bytes.IndexByte(b[ls:], '\n'); i >= 0 {
			le = ls + i
		}
		next := min(le+1, len(b))
		l := bytes.TrimSuffix(b[ls:le], []byte("\r"))
		trimmed := bytes.TrimLeft(l, " \t")
		if len(trimmed) == 0 || trimmed[0] == '#' {
			pos = next
			continue
		}
		m := dotenvKey.FindSubmatchIndex(l)
		if m != nil && m[1] == len(l) {
			pos = next // a bare key sets nothing
			continue
		}
		if m == nil || l[m[1]] != '=' && l[m[1]] != ':' {
			if !shell {
				return fail(n, "not a KEY=VALUE line")
			}
			if why := shellWords(&fs, &urls, l, ls, rel, n, allKeys); why != "" {
				return fail(n, why)
			}
			pos = next
			continue
		}
		key := string(l[m[2]:m[3]])
		i := m[1]
		i++
		for i < len(l) && (l[i] == ' ' || l[i] == '\t') {
			i++
		}
		keySecret := SecretKey(key)
		if sopsKey(key) {
			keySecret, allKeysHere = false, false
		} else {
			allKeysHere = allKeys
		}
		if i == len(l) {
			pos = next // empty value
			continue
		}
		vs := ls + i // absolute offset of the value's first byte
		var start, end int
		var quote byte
		switch q := b[vs]; q {
		case '"', '\'', '`':
			quote = q
			start = vs + 1
			end = -1
			ambiguous := false
			for j := start; j < len(b); j++ {
				c := b[j]
				if c == '\\' && j+1 < len(b) {
					if q == '\'' {
						// python-dotenv reads \' as an escaped quote, Node
						// dotenv as the end of the value.
						ambiguous = ambiguous || b[j+1] == '\''
						j++
						continue
					}
					j++
					continue
				}
				if c == q {
					end = j
					break
				}
			}
			if end < 0 {
				return fail(n, "the quoted value of "+key+" does not close")
			}
			// The rest of the closing line: spaces and a comment only.
			cl := end + 1
			ce := len(b)
			if k := bytes.IndexByte(b[cl:], '\n'); k >= 0 {
				ce = cl + k
			}
			rest := bytes.TrimLeft(bytes.TrimSuffix(b[cl:ce], []byte("\r")), " \t")
			junk := len(rest) > 0 && rest[0] != '#'
			multiLine := bytes.IndexByte(b[vs:cl], '\n') >= 0
			switch {
			case (ambiguous || junk) && multiLine:
				return fail(n, "the quoted value of "+key+" spans lines and is read differently by different dotenv parsers")
			case ambiguous || junk:
				// One line the parsers read differently (Node dotenv as one
				// unquoted value, python-dotenv as a quoted one and more):
				// the whole rest of the line is the value, the longest span.
				quote, start, end = 0, vs, ls+len(l)
				for end > start && (b[end-1] == ' ' || b[end-1] == '\t') {
					end--
				}
			default:
				n += bytes.Count(b[vs:cl], []byte("\n"))
				next = min(ce+1, len(b))
			}
		default:
			start = vs
			end = ls + len(l)
			if c := commentStart(b[vs:end]); c >= 0 {
				end = vs + c
			}
			for end > start && (b[end-1] == ' ' || b[end-1] == '\t') {
				end--
			}
		}
		v := b[start:end]
		if h := hostOf(v); h != "" {
			urls = append(urls, URLHost{File: rel, Key: key, Host: h})
		}
		line := n - bytes.Count(b[vs:end], []byte("\n"))
		if bytes.Contains(v, []byte("://")) && !allKeysHere {
			if !sopsKey(key) {
				fs.urlPassword(v, start, rel, line, key, quote)
			}
		} else {
			fs.add(rel, line, key, start, end, quote, v, classify(v, keySecret, allKeysHere))
		}
		pos = next
	}
	return fs.out, urls, ""
}

// shellName is a shell variable name.
var shellName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// shellWords reads one shell command line of an .envrc, which starts at
// offset base in the file, for NAME=VALUE words (FOO_TOKEN=x make dev, env
// A_KEY='y' cmd) and records their values. A word whose quote does not close
// on the line cannot be delimited: it returns why.
func shellWords(fs *findingSet, urls *[]URLHost, l []byte, base int, rel string, n int, allKeys bool) string {
	for i := 0; i < len(l); {
		for i < len(l) && (l[i] == ' ' || l[i] == '\t') {
			i++
		}
		if i < len(l) && l[i] == '#' {
			return "" // a comment
		}
		ws := i
		for i < len(l) && l[i] != ' ' && l[i] != '\t' {
			switch c := l[i]; c {
			case '\\':
				i += 2
				continue
			case '"', '\'', '`':
				j := i + 1
				for ; j < len(l) && l[j] != c; j++ {
					if l[j] == '\\' && c != '\'' {
						j++
					}
				}
				if j >= len(l) {
					return "a quote does not close on the line"
				}
				i = j + 1
				continue
			}
			i++
		}
		we := min(i, len(l))
		w := l[ws:we]
		eq := bytes.IndexByte(w, '=')
		if eq <= 0 || !shellName.Match(w[:eq]) {
			continue
		}
		key := string(w[:eq])
		start, end := ws+eq+1, we
		var quote byte
		if end-start >= 2 && (l[start] == '"' || l[start] == '\'') && l[end-1] == l[start] &&
			bytes.IndexByte(l[start+1:end-1], l[start]) < 0 {
			quote = l[start]
			start, end = start+1, end-1
		}
		if start >= end {
			continue
		}
		v := l[start:end]
		if h := hostOf(v); h != "" {
			*urls = append(*urls, URLHost{File: rel, Key: key, Host: h})
		}
		if bytes.Contains(v, []byte("://")) && !allKeys {
			fs.urlPassword(v, base+start, rel, n, key, quote)
			continue
		}
		fs.add(rel, n, key, base+start, base+end, quote, v, classify(v, SecretKey(key), allKeys))
	}
	return ""
}

// sopsKey is a key of the metadata sops writes into an encrypted dotenv
// file (sops_version, sops_mac, sops_age__list_0__map_enc, ...): key ids,
// encrypted data keys and the MAC, no secret value.
func sopsKey(key string) bool {
	return len(key) > 5 && strings.EqualFold(key[:5], "sops_")
}

// commentStart is the offset of a # preceded by a space or tab, or -1.
func commentStart(v []byte) int {
	for i := 1; i < len(v); i++ {
		if v[i] == '#' && (v[i-1] == ' ' || v[i-1] == '\t') {
			return i - 1
		}
	}
	return -1
}

func itoa(n int) string {
	var buf [20]byte
	i := len(buf)
	for {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
		if n == 0 {
			break
		}
	}
	return string(buf[i:])
}
