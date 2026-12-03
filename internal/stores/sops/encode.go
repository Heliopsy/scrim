// SPDX-License-Identifier: AGPL-3.0-only

package sops

// Encryption and emission, the writing half of the SOPS format: values are
// sealed with AES-256-GCM under the file's data key exactly as sops does
// (a 32-byte IV, the key path as additional data), the MAC is the SHA-512
// of the values encrypted under the data key with lastmodified as
// additional data, and documents are emitted the way sops emits them
// (YAML indented by 4, JSON indented by a tab, dotenv and INI with the
// flattened metadata).

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"

	"filippo.io/age"
	"filippo.io/age/armor"
	"go.yaml.in/yaml/v4"
)

// writerVersion is the sops release whose file format this writer follows,
// recorded as `version` in the files scrim creates. A file scrim updates
// keeps the version it had.
const writerVersion = "3.13.3"

// yamlIndent is sops' default YAML indentation.
const yamlIndent = 4

// seal encrypts plaintext with AES-256-GCM as sops' aes.Cipher does and
// returns the ENC[...] string. additional is the value's key path (keys
// joined by ':' plus a trailing ':') or, for the MAC, lastmodified.
func seal(key, plaintext []byte, additional, typ string) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCMWithNonceSize(block, 32)
	if err != nil {
		return "", err
	}
	iv := make([]byte, 32)
	if _, err := rand.Read(iv); err != nil {
		return "", err
	}
	out := gcm.Seal(nil, iv, plaintext, []byte(additional))
	data, tag := out[:len(out)-gcm.Overhead()], out[len(out)-gcm.Overhead():]
	return fmt.Sprintf("ENC[AES256_GCM,data:%s,iv:%s,tag:%s,type:%s]",
		base64.StdEncoding.EncodeToString(data), base64.StdEncoding.EncodeToString(iv),
		base64.StdEncoding.EncodeToString(tag), typ), nil
}

// macHex is the MAC text sops encrypts: the SHA-512 in upper-case hex.
func macHex(sum []byte) []byte {
	out := make([]byte, hex.EncodedLen(len(sum)))
	hex.Encode(out, sum)
	return bytes.ToUpper(out)
}

// wrapKey encrypts the data key to one age recipient, armored, as sops
// stores it in `enc`.
func wrapKey(key []byte, r age.Recipient) (string, error) {
	var buf bytes.Buffer
	aw := armor.NewWriter(&buf)
	w, err := age.Encrypt(aw, r)
	if err != nil {
		return "", err
	}
	if _, err := w.Write(key); err != nil {
		return "", err
	}
	if err := w.Close(); err != nil {
		return "", err
	}
	if err := aw.Close(); err != nil {
		return "", err
	}
	return buf.String(), nil
}

// newMeta is the metadata tree of a file, in sops' key order.
func newMeta(recipients []string, encKeys []string, lastMod string, r encRule, version string) *node {
	leaf := func(s string) *node { return &node{kind: kindLeaf, str: true, text: s} }
	m := newMap()
	ages := &node{kind: kindList}
	for i, rc := range recipients {
		item := newMap()
		item.set("recipient", leaf(rc))
		item.set("enc", leaf(encKeys[i]))
		ages.items = append(ages.items, item)
	}
	m.set("age", ages)
	m.set("lastmodified", leaf(lastMod))
	m.set("mac", leaf(""))
	if r.name != "" {
		m.set(r.name, leaf(r.value))
	}
	if r.macOnly {
		m.set("mac_only_encrypted", &node{kind: kindLeaf, text: "True"})
	}
	m.set("version", leaf(version))
	return m
}

// encodeYAML emits a YAML document as sops does.
func encodeYAML(doc *yaml.Node) ([]byte, error) {
	var b bytes.Buffer
	e := yaml.NewEncoder(&b)
	e.SetIndent(yamlIndent)
	if err := e.Encode(doc); err != nil {
		return nil, err
	}
	if err := e.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// encodeJSON emits data with its metadata last, indented by a tab and
// ending in a newline, as sops does.
func encodeJSON(data, meta *node) ([]byte, error) {
	all := newMap()
	all.keys = append(append(all.keys, data.keys...), metadataKey)
	all.vals = append(append(all.vals, data.vals...), meta)
	var compact, out bytes.Buffer
	writeJSON(&compact, all)
	if err := json.Indent(&out, compact.Bytes(), "", "\t"); err != nil {
		return nil, err
	}
	out.WriteByte('\n')
	return out.Bytes(), nil
}

// escapeNewlines is how dotenv and INI files hold a newline in a value.
func escapeNewlines(s string) string { return strings.ReplaceAll(s, "\n", `\n`) }

func toYAML(n *node) *yaml.Node {
	switch n.kind {
	case kindMap:
		y := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		for i, k := range n.keys {
			y.Content = append(y.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: k}, toYAML(n.vals[i]))
		}
		return y
	case kindList:
		y := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		for _, it := range n.items {
			y.Content = append(y.Content, toYAML(it))
		}
		return y
	case kindNull:
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!null", Value: "null"}
	}
	if n.str {
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: n.text}
	}
	switch n.text {
	case "True":
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: "true"}
	case "False":
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: "false"}
	}
	tag := "!!int"
	if strings.ContainsAny(n.text, ".eE") {
		tag = "!!float"
	}
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: tag, Value: n.text}
}

func writeJSON(b *bytes.Buffer, n *node) {
	q := func(s string) {
		e, _ := json.Marshal(s)
		b.Write(e)
	}
	switch n.kind {
	case kindMap:
		b.WriteByte('{')
		for i, k := range n.keys {
			if i > 0 {
				b.WriteByte(',')
			}
			q(k)
			b.WriteByte(':')
			writeJSON(b, n.vals[i])
		}
		b.WriteByte('}')
	case kindList:
		b.WriteByte('[')
		for i, it := range n.items {
			if i > 0 {
				b.WriteByte(',')
			}
			writeJSON(b, it)
		}
		b.WriteByte(']')
	case kindNull:
		b.WriteString("null")
	default:
		switch {
		case n.str:
			q(n.text)
		case n.text == "True":
			b.WriteString("true")
		case n.text == "False":
			b.WriteString("false")
		default:
			b.WriteString(n.text)
		}
	}
}

// flatten is sops' metadata flattening for dotenv and ini: map keys
// joined with __map_, list positions with __list_<n>, booleans in lower
// case.
func flatten(n *node, prefix string) [][2]string {
	var out [][2]string
	switch n.kind {
	case kindMap:
		for i, k := range n.keys {
			p := k
			if prefix != "" {
				p = prefix + flatMap + k
			}
			out = append(out, flatten(n.vals[i], p)...)
		}
	case kindList:
		for i, it := range n.items {
			out = append(out, flatten(it, fmt.Sprintf("%s%s%d", prefix, flatList, i))...)
		}
	default:
		text := n.text
		if !n.str {
			text = strings.ToLower(text)
		}
		out = append(out, [2]string{prefix, text})
	}
	return out
}
