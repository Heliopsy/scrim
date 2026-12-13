# Tasks

## 1. Detection

- [x] 1.1 `internal/apparmor`: read the restriction sysctl, scrim's profiles in /etc/apparmor.d and the process's own label; diagnose the cause and the fix for a binary path; verify: `TestDiagnose`, `TestDiagnoseResolvesSymlinks`, `TestRestricts`
- [x] 1.2 The probe diagnoses permission failures only and carries the fix in `Availability.Fix`; verify: `TestUnavailableAppArmor`, `TestPermissionDenied`
- [x] 1.3 The fix in the namespace refusal, the fallback warning (`Plan.FallbackFix`), the proxy-only refusal, `scrim status` and `scrim doctor`; verify: `TestResolveCarriesFix`, status goldens `run-fs-view-apparmor`

## 2. Profile

- [x] 2.1 Profile text in Ubuntu's form, one per path, refusing paths AppArmor cannot name literally; verify: `TestProfile`, `TestProfilePathWithSpace`, `TestCheckPathRefuses`
- [x] 2.2 `scrim install --apparmor` and `scrim uninstall --apparmor` with their own manifest, a note for a binary a non-root user can replace; verify: `TestAppArmorInstallAndUninstall`, `TestAppArmorInstallNeedsTheRestriction`, `TestAppArmorInstallKeepsAnotherInstallsProfile`, `TestAppArmorInstallFlags`
- [x] 2.3 `scrim install --system` writes the profile for /usr/local/bin/scrim where the kernel restricts user namespaces; verify: `TestSystemInstallWritesAppArmorProfile`, `TestSystemInstallWithoutTheRestrictionWritesNoProfile`, `TestSystemInstallWithoutAppArmorToolsWritesNoProfile`

## 3. VM test

- [x] 3.1 `test/fsview/apparmor-vm-test.sh` in Ubuntu 24.04 with the restriction on: refusal with cause and fix, fallback, doctor; after `install --apparmor` a hidden key is unreadable; moved binary, unloaded profile, uninstall, system install; CI job `apparmor`
- [x] 3.2 Watched the VM test fail with the profile's `userns,` rule removed
- [x] 3.3 Share the VM steps with the eBPF install test (`test/vm/vm.sh`)

## 4. Docs

- [x] 4.1 install.md (Ubuntu), run.md (Namespace view, Checking the view, Agent network, Tests), service.md, limitations.md, CLI reference
