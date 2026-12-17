# Hydra Engine 12.3-hydra.8: release notes

Released 2026-12-17. Based on upstream Ghidra `master` (12.3 DEV) at commit `89a3e1f6f0cf3749f0e894f9dd4cce771955dde7`, the
same as 12.3-hydra.7. `master` was not synced again for this release.

Rule (as in the earlier notes): a claim appears only with the run that produced it.

## What changed

- **`query`** (capability `query`): one bounded question about a program, answered by a query script built into the engine.
  It is the former `RusticQuery.java` of Hydralysis, run through the same path as `script` (PROTOCOL-3.md 8.23).
- **`create_project`** (capability `createProject`): creates an empty project without opening it (PROTOCOL-3.md 8.22).
- **`maxQuick`** defaults to `max(8, CPUs)`, not the CPU count. The lane also bounds the waiters on one lock, so on 4 CPUs the
  fourth client that opened a program at the same moment was refused `busy`. A configured value is unchanged.
- **`waits.foreignBlocked`** no longer records a reader that has just got the lock as blocking the next reader. Only the counter was
  wrong, no request waited longer.
- **A script worker terminated from outside** is now reported as `worker_died`. One that was starting threads at that moment could
  report `unable to create native thread` first, and the request failed as if the script had. The report is in `details.lastFailure`.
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
| `first_open_attribution` | the `maxQuick` default above; in a later run the `foreignBlocked` counter above | engine, both |
| `chaos_oracle` | seven readers behind one refresh, over the same cap | the test sets the lane it needs |
| `per_key_cap_conserving` | the bound on concurrent scripts (2 on a small host) starts further ones 2 s late | the test turns it off |
| `promote_marker` | the second attempt looked at the wrong program | test |

A fifth, `e7_kill_by_hand`, failed in one later run. Repeated on the hosted runner, a worker reported the failure described above in 1 of
60 runs with a kill and in 0 of 360 without one. The test now also sends that report on purpose: it fails on the engine before the fix
and passes with it.

**Run locally** (Windows 11, JVM limited to 4 CPUs): `chaos_oracle` passed 9 of 10 runs; the other served 166 reads where the test
asks for more than 200, on a loaded machine. `first_open_attribution`, with 40 ms between the two steps of the counter that raced,
failed 3 of 3 runs before the fix and passed 6 of 6 with it.

**The variables**: `cpu_profile_override`, `cpu_profile_identical`, `cap_default` and `spill`, which failed on 12.3-hydra.7, pass
with the change on the machine where they failed.

**Not run**: the golden 9.1 gate (its fixture no longer exists), the multiagent bench and soak, Linux and macOS.
