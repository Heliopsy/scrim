// SPDX-License-Identifier: AGPL-3.0-only

package selfupdate

// ReplaceFor runs Replace as it runs on goos, so the Windows path is tested
// everywhere.
func ReplaceFor(path string, binary []byte, goos string) error { return replace(path, binary, goos) }
