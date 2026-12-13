# Tasks

## 1. Verification

- [x] 1.1 `internal/selfupdate`: Sigstore verification of checksums.txt with the release identity and issuer, public-good trust root through TUF; verify: `TestRealReleaseSignatureVerifies`, `TestTamperedChecksumsAreRefused`, `TestWrongIdentityIsRefused`, `TestGarbageBundleIsRefused`, `TestVirtualSignature*`
- [x] 1.2 Fetch: checksums and bundle first, then the archive, sha256 against the verified file, the binary at the top of the archive; verify: `TestFetch*` against a fake release server
- [x] 1.3 Watched the identity and checksum tests fail with the identity check and the sha256 comparison removed

## 2. Replacement

- [x] 2.1 Install method detection (go install, package manager prefixes), writable check, atomic replace with the Windows rename aside; verify: `TestDetect`, `TestReplace`, `TestReplaceFailureKeepsTheOldBinary`, `TestWritableLeavesNothing`
- [x] 2.2 `scrim update`, `--check`, `--version`; verify: `TestUpdate*` in `internal/cli`

## 3. Services

- [x] 3.1 Find services from the unit files scrim install wrote, update the manifest entry of the replaced binary; verify: `TestInstalledServices`, `TestNoteBinaryReplaced`
- [x] 3.2 Restart the user service, the system service as root, print the sudo command otherwise, the Quadlet install command; verify: `TestUpdateRestartsTheUserService`, `TestUpdateSystemServiceAsRoot`, `TestUpdateSystemServiceAsAUser`, `TestUpdateUserServiceOfAnotherBinary`, `TestUpdateQuadletSaysHowToMoveItsImage`

## 4. Docs

- [x] 4.1 install.md (Upgrading), service.md, README quick start, CLI reference
