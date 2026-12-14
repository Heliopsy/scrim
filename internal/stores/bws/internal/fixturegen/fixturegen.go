// SPDX-License-Identifier: AGPL-3.0-only

// Package fixturegen writes the synthetic fixtures of the bws adapter's
// tests (../../fixtures_test.go). It shares no code with the adapter.
package fixturegen

//go:generate go test -run ^TestFixturesUpToDate$ -update .

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"go/format"
	"strings"
)

// The fixtures the fake Secrets Manager serves and the crypto tests check are
// generated here, from synthetic inputs, by an implementation of the
// documented protocol that shares no code with the adapter:
//
//   - an access token 0.<id>.<client secret>:<base64 of 16 bytes>, its key
//     stretched as derive_shareable_key does (HMAC-SHA256 keyed with
//     "bitwarden-accesstoken" over the 16 bytes, HKDF-SHA256 expand with info
//     "sm-access-token" to 64 bytes);
//   - the login's encrypted_payload, {"encryptionKey": "<organisation key>"}
//     as a type 2 encrypted string under that key;
//   - a bearer token whose claims name the organisation (its signature is
//     random bytes: nothing checks it);
//   - project names, keys, values and notes as type 2 encrypted strings
//     under the organisation key: AES-256-CBC with PKCS#7 padding, then
//     HMAC-SHA256 over IV and ciphertext, written 2.<iv>|<ct>|<mac>.
//
// Every key, ID, IV and value comes from fixtureStream, an HMAC-SHA256
// counter stream over fixtureSeed, so the output is the same on every run
// and TestFixturesUpToDate can compare it with the committed file. Nothing
// in it is a real credential or was produced by anyone else's software.
// `go generate ./internal/stores/bws/internal/fixturegen` (or its test with
// -update) rewrites the file.
const fixtureSeed = "scrim bws synthetic fixtures v1"

// fixtureStream returns n deterministic bytes for label.
func fixtureStream(label string, n int) []byte {
	var out []byte
	for i := uint32(0); len(out) < n; i++ {
		m := hmac.New(sha256.New, []byte(fixtureSeed))
		m.Write([]byte(label))
		_ = binary.Write(m, binary.BigEndian, i)
		out = m.Sum(out)
	}
	return out[:n]
}

func fixtureUUID(label string) string {
	b := fixtureStream("uuid/"+label, 16)
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b)
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

// genEncrypt writes plaintext as a type 2 encrypted string under key (64
// bytes: encryption key, then MAC key), with an IV drawn for label.
func genEncrypt(key []byte, label string, plaintext []byte) string {
	encKey, macKey := key[:32], key[32:]
	iv := fixtureStream("iv/"+label, aes.BlockSize)
	pad := aes.BlockSize - len(plaintext)%aes.BlockSize
	padded := append(bytes.Clone(plaintext), bytes.Repeat([]byte{byte(pad)}, pad)...)
	block, err := aes.NewCipher(encKey)
	if err != nil {
		panic(err)
	}
	ct := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ct, padded)
	m := hmac.New(sha256.New, macKey)
	m.Write(iv)
	m.Write(ct)
	b64 := base64.StdEncoding.EncodeToString
	return "2." + b64(iv) + "|" + b64(ct) + "|" + b64(m.Sum(nil))
}

// genShareableKey is derive_shareable_key, written from its description.
func genShareableKey(secret16 []byte, name, info string) []byte {
	m := hmac.New(sha256.New, []byte("bitwarden-"+name))
	m.Write(secret16)
	k, err := hkdf.Expand(sha256.New, m.Sum(nil), info, 64)
	if err != nil {
		panic(err)
	}
	return k
}

// fixtureLongValue is a multi-line value of several hundred bytes, so a
// value spans many cipher blocks.
func fixtureLongValue() string {
	var b strings.Builder
	for i := range 20 {
		fmt.Fprintf(&b, "synthetic fixture line %02d: %x\n", i, fixtureStream(fmt.Sprintf("long/%d", i), 4))
	}
	return b.String()
}

// fixturePlain are the plaintexts of the generated ciphertexts, by field of
// fixtureCipher. Each field gets its own IV, so two fields with the same
// plaintext still have different ciphertexts; a secret that reuses another's
// ciphertext does so in seedFixtures.
var fixturePlain = []struct{ field, plain string }{
	{"prodName", "Production"},
	{"stagingName", "Staging"},
	{"firstKey", "API_KEY"},
	{"firstValue", "🔑 synthetic api key"},
	{"firstNote", ""},
	{"secondKey", "DB_PASSWORD"},
	{"secondNote", "synthetic note"},
	{"thirdKey", "shared-secret"},
	{"sharedValue", "⏱️ synthetic shared value"},
	{"fourthKey", "other"},
	{"fourthNote", ""},
	{"longValue", fixtureLongValue()},
}

// Generate returns the source of fixtures_test.go.
func Generate() []byte {
	b64 := base64.StdEncoding.EncodeToString
	b64url := base64.RawURLEncoding.EncodeToString

	tokenID := fixtureUUID("access-token")
	clientSecret := b64url(fixtureStream("client-secret", 30))[:30]
	tokenKey16 := fixtureStream("access-token-key", 16)
	token := "0." + tokenID + "." + clientSecret + ":" + b64(tokenKey16)
	tokenKey := genShareableKey(tokenKey16, "accesstoken", "sm-access-token")

	org := fixtureUUID("organization")
	orgKey := fixtureStream("organization-key", 64)
	payloadJSON, _ := json.Marshal(map[string]string{"encryptionKey": b64(orgKey)})
	payload := genEncrypt(tokenKey, "login-payload", payloadJSON)

	header, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "at+jwt"})
	claims, _ := json.Marshal(map[string]any{
		"nbf": 1767225600, "exp": 1767229200, "iat": 1767225600, "iss": "http://localhost",
		"client_id": tokenID, "sub": fixtureUUID("service-account"), "organization": org,
		"jti": strings.ToUpper(hex.EncodeToString(fixtureStream("jti", 16))), "scope": []string{"api.secrets"},
	})
	jwt := b64url(header) + "." + b64url(claims) + "." + b64url(fixtureStream("jwt-signature", 256))

	var src bytes.Buffer
	p := func(format string, args ...any) { fmt.Fprintf(&src, format, args...) }
	p("// Code generated by internal/fixturegen; DO NOT EDIT.\n\n")
	p("// SPDX-License-Identifier: AGPL-3.0-only\n\npackage bws\n\n")
	p("// Synthetic fixtures: see internal/fixturegen for how they are made.\n")
	p("const (\n")
	p("fixtureToken = %q\n", token)
	p("fixtureTokenID = %q\n", tokenID)
	p("fixtureSecret = %q\n", clientSecret)
	p("// fixtureKeyB64 is the key part of fixtureToken.\n")
	p("fixtureKeyB64 = %q\n", b64(tokenKey16))
	p("// fixtureTokenKey is the key derived from fixtureKeyB64.\n")
	p("fixtureTokenKey = %q\n", b64(tokenKey))
	p("fixtureOrg = %q\n", org)
	p("fixtureOrgKey = %q\n", b64(orgKey))
	p("// fixturePayload is the login's encrypted_payload: fixtureOrgKey under fixtureTokenKey.\n")
	p("fixturePayload = %q\n", payload)
	p("// fixtureJWT is a bearer token naming fixtureOrg; its signature is random.\n")
	p("fixtureJWT = %q\n", jwt)
	p(")\n\n")
	p("// fixtureCipher holds type 2 encrypted strings under fixtureOrgKey and\n// what they decrypt to.\n")
	p("var fixtureCipher = struct {\n")
	for _, f := range fixturePlain {
		p("%s, %s string\n", f.field, "plain"+strings.ToUpper(f.field[:1])+f.field[1:])
	}
	p("}{\n")
	for _, f := range fixturePlain {
		p("%s: %q,\n", f.field, genEncrypt(orgKey, "cipher/"+f.field, []byte(f.plain)))
		p("%s: %q,\n", "plain"+strings.ToUpper(f.field[:1])+f.field[1:], f.plain)
	}
	p("}\n")
	out, err := format.Source(src.Bytes())
	if err != nil {
		panic(fmt.Sprintf("generated fixtures do not parse: %v\n%s", err, src.Bytes()))
	}
	return out
}
