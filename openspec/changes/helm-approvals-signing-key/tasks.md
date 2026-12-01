# Tasks

## 1. Chart

- [x] 1.1 Secret slot `approvals` (key `signing-key`), generated and kept unless `config.approvals.signing-key`, `secrets.existing.approvals` or an ExternalSecret supplies it; mounted into central scrim; verify: `tests/secrets_test.yaml`, `tests/deployment_test.yaml`, watched failing without the template change
- [x] 1.2 Reference in `chart-defaults.yaml`, read before the user's configuration; verify: `tests/config_test.yaml`, golden `existing-ca` (existing ConfigMap and Secret) and `approvals-config-key`
- [x] 1.3 Refuse `config.approvals.signing-key` with the `approvals` slot; verify: `tests/refusals_test.yaml`, golden `fail/approvals-key-twice`
- [x] 1.4 `test/k8s/golden.sh` masks the generated key and validates `chart-defaults.yaml`; `scripts/deploy-examples/check.sh` stubs the slot; GitOps example values take the key from `scrim-keys`

## 2. Docs

- [x] 2.1 docs/kubernetes.md (Approvals signing key, what the chart sets, upgrades), docs/approvals.md, the chart README, docs/deploy/argocd.md and flux.md, docs/limitations.md entry shrunk, generated values reference
