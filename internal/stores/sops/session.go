// SPDX-License-Identifier: AGPL-3.0-only

package sops

import (
	"io/fs"
	"os"
	"path/filepath"

	"github.com/heliopsy/scrim/internal/config"
)

// Values of the `session-files` option: what a `scrim run` session sees of
// the store's files.
const (
	// SessionFilesEncrypted shows the files sops encrypted and hides every
	// other file under the root. The age identity stays hidden either way,
	// so a session reads ciphertext only. The default: a repository that
	// tracks its sops files keeps working in a session (git status, stash
	// and pull read every tracked file), and the same ciphertext is in the
	// repository's history anyway.
	SessionFilesEncrypted = "encrypted"
	// SessionFilesHidden hides the whole root, or every listed file.
	SessionFilesHidden = "hidden"
)

// maxSessionWalk bounds the files looked at under a root; a larger root is
// hidden whole.
const maxSessionWalk = 10000

// SessionHidden returns the paths a session must not read for one key
// material value of a sops store instance: the value itself with
// `session-files: hidden`, and otherwise the files that are not sops
// encrypted (under a root, every such file; a listed file, itself when not
// encrypted). A root that cannot be read whole is hidden whole.
func SessionHidden(inst config.Instance, field, path string) []string {
	mode := inst.String("session-files")
	if mode == "" {
		mode = SessionFilesEncrypted
	}
	if mode != SessionFilesEncrypted {
		return []string{path}
	}
	format := Format(inst.String("format"))
	if format == "" {
		format = FormatAuto
	}
	maxSize := int64(DefaultMaxSize)
	if field != "root" {
		if encryptedFile(path, format, maxSize) {
			return nil
		}
		return []string{path}
	}
	var hidden []string
	n := 0
	err := filepath.WalkDir(path, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if n++; n > maxSessionWalk {
			return fs.SkipAll
		}
		if d.IsDir() || filepath.Base(p) == ".sops.yaml" {
			// The creation rules name recipients (public keys) only.
			return nil
		}
		if !encryptedFile(p, format, maxSize) {
			hidden = append(hidden, p)
		}
		return nil
	})
	if err != nil || n > maxSessionWalk {
		return []string{path}
	}
	return hidden
}

// encryptedFile reports whether p is a regular file of at most maxSize
// bytes that parses as a sops document with valid sops metadata.
func encryptedFile(p string, format Format, maxSize int64) bool {
	st, err := os.Stat(p)
	if err != nil || !st.Mode().IsRegular() || st.Size() > maxSize {
		return false
	}
	b, err := os.ReadFile(p) //nolint:gosec // a configured store path
	if err != nil {
		return false
	}
	if format == FormatAuto {
		format = detect(filepath.ToSlash(p))
	}
	_, meta, err := parseDoc(format, b)
	if err != nil || meta == nil {
		return false
	}
	_, err = parseMetadata(meta)
	return err == nil
}
