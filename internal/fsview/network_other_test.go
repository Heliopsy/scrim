// SPDX-License-Identifier: AGPL-3.0-only

//go:build unix && !linux

package fsview

const envNetChild = "SCRIM_FSVIEW_TEST_NET"

func netChild() int { return 2 }

const envNFTChild = "SCRIM_FSVIEW_TEST_NFT"

func nftChild() int { return 2 }

const envSeccompChild = "SCRIM_FSVIEW_TEST_SECCOMP"

func seccompChild() int { return 2 }
