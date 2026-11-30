## Why

docs/limitations.md listed two identity defaults that allow more than an operator is likely to
expect. `identity.kubernetes.unmapped` defaulted to `derive`, so any pod that can mint a token for
scrim's audience became the agent `NAMESPACE/NAME` and got whatever the rules allow an agent of that
name, including the built-in injection toward bound hosts. `identity.refuse-unchecked-writes`
defaulted to empty, so agents with their own store identity wrote to stores that cannot check a
write (`awssm`, `ssm`, `azkv`, `infisical`, `doppler`, `onepassword`) with scrim's own identity,
unchecked, with only a `scrim doctor` warning. Client certificates already default to `unknown`.

## What Changes

- **BREAKING** `identity.kubernetes.unmapped` defaults to `unknown`, in scrim and in the Helm chart
  (`identity.kubernetes.unmapped`). A verified service account no `identity.kubernetes.agents` rule
  maps is an unknown caller. scrim logs one warning per such account naming its namespace and
  service account, `identity.kubernetes.agents` and `identity.kubernetes.unmapped: derive`.
- **BREAKING** `identity.refuse-unchecked-writes` defaults to `["*"]`. An agent's write to a
  governed store that cannot check it is refused; the refusal is logged as a warning naming the
  setting, and the agent's error names it too. `[]` restores the old behaviour, a list of store
  names refuses only for those.
- The old behaviour is one setting each: `identity.kubernetes.unmapped: derive`,
  `identity.refuse-unchecked-writes: []`. docs/identity.md has an upgrade section.
- The chart examples and the production example map agent service accounts in
  `identity.kubernetes.agents`. The Kubernetes end-to-end tests that check derived agent names set
  `unmapped: derive`.

## Impact

- Affected specs: agent-identity, deployment.
- Affected code: internal/agentapi (setting default, write refusal setting, resolver logger),
  internal/identity (KubeResolver default and warning), internal/agentstore (setting default, error
  text), internal/agenttools (refusal log), deploy/helm/scrim (values, goldens), deploy/examples,
  test/k8s.
- Users: Kubernetes agents without a mapping lose injection, tools and grants until mapped; agents
  writing to AWS, Azure Key Vault, Infisical, Doppler or 1Password Connect with their own identity
  are refused until the store is left out of `identity.refuse-unchecked-writes`. The release is a
  major version.
