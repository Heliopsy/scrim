## Why

A catalog entry without `inject` let its value go into request headers only. Uploading a file or
posting a form to a bound host failed with `403 undeclared_location`, and users and agents had to
find the `inject` option in the source. The host binding is what decides where a value may go; the
location list narrows it further, which few entries need.

## What Changes

- A catalog entry or inferred project binding without `inject` injects anywhere in a request to its
  bound hosts: headers, cookies, query, path and body. An entry that lists `inject` is unchanged.
- docs/catalog.md, docs/run.md and the README say so, with a complete example for a project's `.env`.

## Impact

- Code: `dataplane/crates/scrim-toolproxy/src/proto.rs` (the default for an empty location list).
- Specs: credential-injection (Injection locations).
- Upgrade: entries without `inject` now also inject into query, path and body toward their bound
  hosts. Add `inject: [header]` to keep the old behaviour.
