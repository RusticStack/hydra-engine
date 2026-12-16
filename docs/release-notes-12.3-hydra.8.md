# Hydra Engine 12.3-hydra.8: release notes

Released 2026-12-16. Based on upstream Ghidra `master` (12.3 DEV) at commit `89a3e1f6f0cf3749f0e894f9dd4cce771955dde7`, the
same as 12.3-hydra.7. `master` was not synced again for this release.

Rule (as in the earlier notes): a claim appears only with the run that produced it.

## What changed

- **`query`** (capability `query`): one bounded question about a program, answered by a query script built into the engine.
  It is the former `RusticQuery.java` of Hydralysis, run through the same path as `script` (PROTOCOL-3.md 8.23).
- **`create_project`** (capability `createProject`): creates an empty project without opening it (PROTOCOL-3.md 8.22).
- **`maxQuick`** defaults to `max(8, CPUs)`, not the CPU count. The lane also bounds the waiters on one lock, so on 4 CPUs the
  fourth client that opened a program at the same moment was refused `busy`. A configured value is unchanged.
- **`HYDRA_*` variables** reach a daemon started through WMI or a scheduled task. This is the open investigation named in the
  notes of 12.3-hydra.7.

## Tests

**Before publishing**: the release workflow builds the zip from the tagged commit, unzips it and runs `session_smoke.py`,
`daemon_tests.py` and `contract_tests.py` on it on a hosted 4-CPU Windows runner. It publishes only when all pass. The long suites are
not covered by `.github/local-test-record.json` this time: that record is for 12.3-hydra.7.

**Failures found on the hosted runner, and their fixes.** Four tests failed in the first CI run of the `query` change. All four
also fail on the released 12.3-hydra.7, three of them once its JVM is limited to 4 CPUs:

| Test | Cause | Fix |
|---|---|---|
| `first_open_attribution` | the `maxQuick` default above | engine |
| `chaos_oracle` | seven readers behind one refresh, over the same cap | the test sets the lane it needs |
| `per_key_cap_conserving` | the bound on concurrent scripts (2 on a small host) starts further ones 2 s late | the test turns it off |
| `promote_marker` | the second attempt looked at the wrong program | test |

**Run locally** (Windows 11, JVM limited to 4 CPUs): `chaos_oracle` passed 9 of 10 runs; the other served 166 reads where the test
asks for more than 200, on a loaded machine. In an earlier run, before the test's change, it once counted one wait of a reader as
blocked by another client (`foreignBlocked` 1). That was not seen again and its cause is not known.

**The variables**: `cpu_profile_override`, `cpu_profile_identical`, `cap_default` and `spill`, which failed on 12.3-hydra.7, pass
with the change on the machine where they failed.

**Not run**: the golden 9.1 gate (its fixture no longer exists), the multiagent bench and soak, Linux and macOS.
