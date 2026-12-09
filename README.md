# scrim fuzzing corpus

Written by the scheduled run of `.github/workflows/fuzz.yaml` (`scripts/fuzz.sh corpus-push`) and
replaced by a single commit after each run. `rust/<crate>/<target>` and `go/<package>/<FuzzName>`
hold each target's inputs, `stats.json` the fuzzing time and runs behind them. Inputs are generated
bytes, never secrets. docs/leak-assurance.md, "Fuzzing", on the main branch describes the setup.
