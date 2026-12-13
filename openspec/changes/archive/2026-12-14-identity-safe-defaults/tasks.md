# Tasks

## 1. Defaults

- [x] 1.1 `identity.kubernetes.unmapped` defaults to `unknown`; `KubeResolver` treats an empty
  `Unmapped` as unknown; verify: `TestSafeIdentityDefaults`, `TestKubeUnmappedDefaultsToUnknown`
- [x] 1.2 `identity.refuse-unchecked-writes` defaults to `["*"]`; `[]` and `derive` restore the old
  behaviour from the environment; verify: `TestSafeIdentityDefaults`

## 2. Logs

- [x] 2.1 One warning per unmapped service account, naming the settings to change and never the
  token; verify: `TestKubeUnmappedDefaultsToUnknown`
- [x] 2.2 A write refused by `identity.refuse-unchecked-writes` is logged with the setting, a store's
  own refusal is not; verify: `TestWriteRefusedBySettingIsLogged`, `TestWritesAdapter`

## 3. Chart, examples, tests

- [x] 3.1 Chart value `identity.kubernetes.unmapped: unknown`, schema, helm-values.md, goldens;
  verify: `just helm-test`
- [x] 3.2 Chart and Flux examples map `identity.kubernetes.agents`; the k8s, edge and identity
  end-to-end configs set `unmapped: derive` where they check derived names

## 4. Docs

- [x] 4.1 `just config-docs`; docs/identity.md "Upgrading from 1.x"; kubernetes.md, deploy/helm.md,
  edge-forwarder.md, agent-tools.md; the two docs/limitations.md entries shrunk
