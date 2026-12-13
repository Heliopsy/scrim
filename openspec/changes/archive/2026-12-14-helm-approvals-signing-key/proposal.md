## Why

Decision links are signed with `approvals.signing-key`. Without it each scrim process signs with a
random key of its own, so with several replicas a link signed by one replica fails on another, and
every link dies on restart (docs/limitations.md, "Decision links need a shared key"). The Helm
chart never set the key, so every chart install with more than one replica had broken links
unless the operator mounted a key and referenced it in `config` by hand.

## What Changes

- Chart: a new Secret slot `approvals` (key `signing-key`). Unless `config.approvals.signing-key`
  is set, the chart supplies the key from it: generated on the first install into
  `<fullname>-approvals` (64 hex characters, `helm.sh/resource-policy: keep`, read back with
  `lookup` on upgrade), or from `secrets.existing.approvals` or an ExternalSecret like every other
  slot. It is mounted into central scrim at `/run/secrets/scrim/approvals`.
- Chart: the reference goes in a new ConfigMap file `chart-defaults.yaml`, which `SCRIM_CONFIG`
  lists before the user's configuration, so a key in an `existingConfigMap` wins over it.
- Chart: refuse `config.approvals.signing-key` together with the `approvals` slot.
- Without `lookup` (`helm template`, Argo CD) the generated key is new at every render; the docs
  say to use `secrets.existing.approvals` there, and the GitOps example values do.

## Impact

- Specs: deployment (new requirement for the shared approvals signing key).
- Chart: `templates/secrets.yaml`, `config.yaml`, `deployment.yaml`, `validate.yaml`, `_scrim.tpl`,
  `values.yaml`, tests and golden cases; `test/k8s/golden.sh` masks the key and validates
  `chart-defaults.yaml`.
- Upgrades: the first upgrade generates the key and rolls central scrim (the ConfigMap checksum
  changes). Links sent before the roll were signed with the old per-process keys and stop
  working; pending approvals can still be decided with `scrim approve`.
