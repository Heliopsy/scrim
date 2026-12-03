// SPDX-License-Identifier: AGPL-3.0-only

package sops

// Where the files live: a root directory (`root`), every reference a path
// under it opened through an os.Root, or a list of files (`files`), every
// reference one file's name.

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// backend is the file access of one store instance.
type backend interface {
	// valid reports whether p (a reference path) can name a file.
	valid(p string) bool
	// open opens the file p names for reading.
	open(p string) (*os.File, error)
	// entries lists the regular files the scope covers.
	entries(sc scope) ([]entry, error)
	// abs is the absolute path of the file p names.
	abs(p string) string
	// sopsConfig finds the .sops.yaml sops would use for the file p names
	// (creation.go): its content, the file's path relative to its
	// directory, and where it is. errNoRule means there is none.
	sopsConfig(p string) (cfg []byte, rel, where string, err error)
	// health checks the files can still be reached.
	health() error
	// replace makes b the content of the file p names. cur is the file as
	// read before the change, nil for a new file.
	replace(p string, b []byte, cur fs.FileInfo) error
	close() error
}

// tempName is a hidden sibling of base for a staged write.
func tempName(base string) (string, error) {
	r := make([]byte, 6)
	if _, err := rand.Read(r); err != nil {
		return "", err
	}
	return "." + base + ".scrim-" + hex.EncodeToString(r) + ".tmp", nil
}

// rootBackend serves every file under one directory, through an os.Root
// so no reference leaves it.
type rootBackend struct {
	dir  string
	root *os.Root
}

func (b *rootBackend) valid(p string) bool {
	c, ok := clean(p)
	return ok && c != "."
}

func (b *rootBackend) open(p string) (*os.File, error) { return b.root.Open(p) }

func (b *rootBackend) abs(p string) string { return filepath.Join(b.dir, filepath.FromSlash(p)) }

// sopsConfig looks for .sops.yaml in the file's directory and its parents
// up to the root through the os.Root, so a .sops.yaml that is a symlink
// out of the root, or reached through one, is refused rather than read;
// above the root it continues from the configured root's parent, a path
// no reference chooses.
func (b *rootBackend) sopsConfig(p string) ([]byte, string, string, error) {
	c, ok := clean(p)
	if !ok || c == "." {
		return nil, "", "", errOutside{"the path leaves the store root"}
	}
	segs := strings.Split(c, "/")
	for i := len(segs) - 1; i >= 0; i-- {
		dir := path.Join(segs[:i]...)
		cand := path.Join(dir, sopsConfigName)
		cfg, err := b.root.ReadFile(cand)
		if err == nil {
			return cfg, path.Join(segs[i:]...), filepath.Join(b.dir, filepath.FromSlash(cand)), nil
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return nil, "", "", errOutside{fmt.Sprintf("%s cannot be read inside the store root (a symlink out of it, or not a file)", cand)}
		}
	}
	return findSopsConfigFrom(filepath.Dir(b.dir), filepath.Base(b.dir)+"/"+c)
}

func (b *rootBackend) health() error {
	f, err := b.root.Open(".")
	if err != nil {
		return err
	}
	return f.Close()
}

func (b *rootBackend) close() error { return b.root.Close() }

// entries lists regular files under the scope's directory, following
// symlinks only where they stay inside the root.
func (b *rootBackend) entries(sc scope) ([]entry, error) {
	fi, err := b.root.Stat(sc.dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	if fi.Mode().IsRegular() {
		return []entry{{sc.dir, fi}}, nil
	}
	if !fi.IsDir() {
		return nil, nil
	}
	var out []entry
	err = fs.WalkDir(b.root.FS(), sc.dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			return err
		}
		if d.IsDir() || skipName(p) {
			return nil
		}
		fi, err := b.root.Stat(p)
		if err != nil || !fi.Mode().IsRegular() {
			return nil //nolint:nilerr // unreadable and non-regular entries are skipped, not fatal
		}
		out = append(out, entry{p, fi})
		return nil
	})
	return out, err
}

// replace writes a sibling temporary file, syncs it and renames it over
// the file, so a reader sees the old file or the new one, never a part.
// The root directory is hidden from sessions whole, so replacing the
// file's inode inside it hides nothing less. A symlink is refused: the
// rename would replace the link, not its target.
func (b *rootBackend) replace(p string, data []byte, cur fs.FileInfo) error {
	mode := fs.FileMode(0o600)
	if cur != nil {
		lfi, err := b.root.Lstat(p)
		if err != nil {
			return err
		}
		if lfi.Mode()&fs.ModeSymlink != 0 {
			return errSymlink
		}
		mode = cur.Mode().Perm()
	} else if err := b.root.MkdirAll(path.Dir(p), 0o700); err != nil {
		return err
	}
	name, err := tempName(path.Base(p))
	if err != nil {
		return err
	}
	tmp := path.Join(path.Dir(p), name)
	f, err := b.root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if err := writeSync(f, data); err != nil {
		_ = b.root.Remove(tmp)
		return err
	}
	if cur == nil {
		// A file created meanwhile is not replaced: Link fails if p
		// exists. Where links are not supported, rename.
		err = b.root.Link(tmp, p)
		if err == nil {
			_ = b.root.Remove(tmp)
			syncDir(b.root, path.Dir(p))
			return nil
		}
		if errors.Is(err, fs.ErrExist) {
			_ = b.root.Remove(tmp)
			return errAppeared
		}
	}
	if err := b.root.Rename(tmp, p); err != nil {
		_ = b.root.Remove(tmp)
		return err
	}
	syncDir(b.root, path.Dir(p))
	return nil
}

// errSymlink: scrim does not replace a symlink inside a root.
var errSymlink = errors.New("the file is a symlink; scrim replaces files by renaming and does not write through a link under root")

func writeSync(f *os.File, data []byte) error {
	_, err := f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// syncDir makes a rename durable; a failure only loses durability.
func syncDir(r *os.Root, dir string) {
	if d, err := r.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
}

// FileEntry is one file of a `files` store.
type FileEntry struct {
	// Name is the reference path that names the file: its base name, or
	// the item's `name`.
	Name string
	// Path is the file's absolute path.
	Path string
}

// filesBackend serves a fixed list of files, each named by its entry.
type filesBackend struct {
	files []FileEntry
	byKey map[string]string
}

func newFilesBackend(files []FileEntry) *filesBackend {
	b := &filesBackend{files: files, byKey: map[string]string{}}
	for _, f := range files {
		b.byKey[f.Name] = f.Path
	}
	return b
}

func (b *filesBackend) valid(p string) bool { _, ok := b.byKey[p]; return ok }

func (b *filesBackend) open(p string) (*os.File, error) {
	abs, ok := b.byKey[p]
	if !ok {
		return nil, fs.ErrNotExist
	}
	return os.Open(abs)
}

func (b *filesBackend) abs(p string) string { return b.byKey[p] }

// sopsConfig looks for .sops.yaml from the listed file's directory up, as
// sops does. The path is the configured one, never the reference's.
func (b *filesBackend) sopsConfig(p string) ([]byte, string, string, error) {
	for _, f := range b.files {
		if f.Name == p {
			return findSopsConfigFrom(filepath.Dir(f.Path), filepath.Base(f.Path))
		}
	}
	return nil, "", "", errOutside{"not one of the store's files"}
}

// health checks every file's directory is still there; a file itself may
// be missing until it is first written.
func (b *filesBackend) health() error {
	for _, f := range b.files {
		fi, err := os.Stat(filepath.Dir(f.Path))
		if err != nil {
			return fmt.Errorf("directory of %s: %w", f.Name, err)
		}
		if !fi.IsDir() {
			return fmt.Errorf("directory of %s is not a directory", f.Name)
		}
	}
	return nil
}

func (b *filesBackend) close() error { return nil }

func (b *filesBackend) entries(sc scope) ([]entry, error) {
	var out []entry
	for _, f := range b.files {
		if !sc.covers(f.Name) {
			continue
		}
		fi, err := os.Stat(f.Path)
		if err != nil || !fi.Mode().IsRegular() {
			continue
		}
		out = append(out, entry{f.Name, fi})
	}
	return out, nil
}

// replace creates a new file with a temporary sibling renamed into place.
// An existing file is rewritten in place, keeping its inode: `scrim run`
// hides each listed file by mounting over it in the session's namespace,
// and a rename over the file would detach that mount and show the new
// file to running sessions. The new content is first written and synced
// to a temporary sibling, which is left behind, named in the error, if the
// in-place write fails, and removed otherwise. A symlink is written
// through to its target.
func (b *filesBackend) replace(p string, data []byte, cur fs.FileInfo) error {
	abs, ok := b.byKey[p]
	if !ok {
		return fs.ErrNotExist
	}
	if cur == nil {
		return createRenamed(abs, data)
	}
	target, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return err
	}
	name, err := tempName(filepath.Base(target))
	if err != nil {
		return err
	}
	staged := filepath.Join(filepath.Dir(target), name)
	sf, err := os.OpenFile(staged, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if err := writeSync(sf, data); err != nil {
		_ = os.Remove(staged)
		return err
	}
	f, err := os.OpenFile(target, os.O_WRONLY, 0)
	if err != nil {
		_ = os.Remove(staged)
		return err
	}
	_, err = f.WriteAt(data, 0)
	if err == nil {
		err = f.Truncate(int64(len(data)))
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("writing in place failed, the complete new file is kept at %s: %w", staged, err)
	}
	_ = os.Remove(staged)
	return nil
}

func createRenamed(abs string, data []byte) error {
	name, err := tempName(filepath.Base(abs))
	if err != nil {
		return err
	}
	tmp := filepath.Join(filepath.Dir(abs), name)
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if err := writeSync(f, data); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	// A file created meanwhile is not replaced: Link fails if abs exists.
	// Where links are not supported, rename.
	if err := os.Link(tmp, abs); err != nil {
		if errors.Is(err, fs.ErrExist) {
			_ = os.Remove(tmp)
			return errAppeared
		}
		if err := os.Rename(tmp, abs); err != nil {
			_ = os.Remove(tmp)
			return err
		}
	} else {
		_ = os.Remove(tmp)
	}
	if d, err := os.Open(filepath.Dir(abs)); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// errAppeared: a file scrim was creating was created by someone else
// first.
var errAppeared = errors.New("the file appeared while scrim was creating it")

// covers reports whether a scope covers the name of a listed file.
func (s scope) covers(name string) bool {
	if s.glob != "" {
		return strings.HasPrefix(name, s.glob)
	}
	return s.dir == "." || name == s.dir || strings.HasPrefix(name, s.dir+"/")
}
