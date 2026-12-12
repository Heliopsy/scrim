// SPDX-License-Identifier: AGPL-3.0-only

//go:build !linux

package run

import "errors"

// The session cache directory serves the namespace view and the session
// network, which need Linux.

type sessionCacheState struct{}

func (p *Prepared) sessionCache() (string, error) {
	return "", errors.New("the session cache directory needs Linux")
}

func (p *Prepared) removeSessionCache() { p.cache = sessionCacheState{} }

func (p *Prepared) planTmpDir() error { return nil }
