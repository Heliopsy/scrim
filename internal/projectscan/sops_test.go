// SPDX-License-Identifier: AGPL-3.0-only

package projectscan

import (
	"crypto/rand"
	"encoding/base64"
	"testing"
)

// enc is a value in sops's ciphertext shape, from random bytes.
func enc(t *testing.T, typ string) string {
	t.Helper()
	b64 := func(n int) string {
		b := make([]byte, n)
		if _, err := rand.Read(b); err != nil {
			t.Fatal(err)
		}
		return base64.StdEncoding.EncodeToString(b)
	}
	return "ENC[AES256_GCM,data:" + b64(23) + ",iv:" + b64(32) + ",tag:" + b64(16) + ",type:" + typ + "]"
}

func findingKeys(t *testing.T, dir string, o Options) map[string]bool {
	t.Helper()
	r, err := Scan(dir, o)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Wipe()
	if len(r.Unparsed) != 0 {
		t.Errorf("unparsed: %+v", r.Unparsed)
	}
	out := map[string]bool{}
	for _, f := range r.Findings {
		out[f.File+"#"+f.Key] = true
	}
	return out
}

// TestSopsCiphertextIsNotASecret: sops-encrypted dotenv, YAML and JSON
// files give no findings (their values are ciphertext, their metadata key
// ids, encrypted data keys and a MAC), with all-keys too, so they are
// neither redacted, overlaid nor offered to `scrim project move`.
func TestSopsCiphertextIsNotASecret(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, ".env", "API_TOKEN="+enc(t, "str")+"\nDB_PASSWORD="+enc(t, "str")+"\n"+
		"sops_version=3.9.4\nsops_mac="+enc(t, "str")+"\n"+
		"sops_age__list_0__map_recipient=age1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq\n"+
		"sops_age__list_0__map_enc=-----BEGIN AGE ENCRYPTED FILE-----\\n"+enc(t, "str")+"\\n-----END AGE ENCRYPTED FILE-----\\n\n"+
		"sops_lastmodified=2026-12-01T10:00:00Z\n")
	write(t, dir, "config/secrets.yaml", "database:\n  password: "+enc(t, "str")+"\n  port: "+enc(t, "int")+"\n"+
		"sops:\n  age:\n    - recipient: age1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq\n      enc: |\n        -----BEGIN AGE ENCRYPTED FILE-----\n"+
		"        "+enc(t, "str")+"\n        -----END AGE ENCRYPTED FILE-----\n  mac: "+enc(t, "str")+"\n  version: 3.9.4\n")
	write(t, dir, "config/secrets.json", "{\n  \"api_key\": \""+enc(t, "str")+"\",\n  \"sops\": {\n    \"kms\": null,\n"+
		"    \"age\": [\n      {\n        \"recipient\": \"age1qqqq\",\n        \"enc\": \"-----BEGIN AGE ENCRYPTED FILE-----\\n"+enc(t, "str")+"\\n-----END AGE ENCRYPTED FILE-----\\n\"\n      }\n    ],\n"+
		"    \"mac\": \""+enc(t, "str")+"\",\n    \"version\": \"3.9.4\"\n  }\n}\n")
	for _, allKeys := range []bool{false, true} {
		var o Options
		if allKeys {
			o.Extra = []Pattern{{Glob: "**", AllKeys: true}}
		}
		if got := findingKeys(t, dir, o); len(got) != 0 {
			t.Errorf("all-keys %v: sops files gave findings %v", allKeys, got)
		}
	}
}

// TestSopsMixedAndLookalike: a plain secret next to sops values is still
// found, and a value that only starts like sops ciphertext is a secret.
func TestSopsMixedAndLookalike(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, ".env", "API_TOKEN="+enc(t, "str")+"\nPLAIN_TOKEN="+gen(t)+"\n"+
		"FAKE_SECRET=ENC["+gen(t)+"]\n"+
		"ALMOST_SECRET="+enc(t, "str")[:40]+"\n")
	got := findingKeys(t, dir, Options{})
	for _, k := range []string{".env#PLAIN_TOKEN", ".env#FAKE_SECRET", ".env#ALMOST_SECRET"} {
		if !got[k] {
			t.Errorf("%s was not found", k)
		}
	}
	if got[".env#API_TOKEN"] {
		t.Error("sops ciphertext was taken for a secret")
	}
	for _, v := range []string{enc(t, "str"), enc(t, "int"), "ENC[AES256_GCM,data:,iv:QUFB,tag:QUFB,type:str]"} {
		if !SopsCiphertext([]byte(v)) {
			t.Errorf("a sops value is not recognised")
		}
	}
	for _, v := range []string{"ENC[x]", "ENC[AES256_GCM,data:QUFB,iv:QUFB,tag:QUFB,type:str] tail", "enc[AES256_GCM,data:QUFB,iv:QUFB,tag:QUFB,type:str]"} {
		if SopsCiphertext([]byte(v)) {
			t.Errorf("%q taken for sops ciphertext", v)
		}
	}
}
