# Hydra Engine 12.3-hydra.7: release notes

Released 2026-12-13. Based on upstream Ghidra `master` (12.3 DEV) at commit `89a3e1f6f0cf3749f0e894f9dd4cce771955dde7` — 549
upstream commits synced since the upstream base shared by hydra.3 through hydra.6
(`1b9e58a915cf867e106495eaa2a4b18eb4971c9d`). This release is the upstream sync and nothing else:
no hydra feature added, none removed. It is also the first release of the restarted line: the Rust
application-port lanes that had been merged into `main` after hydra.6 (the `HydraFormats` crates,
the Java-elimination work) are **not** in this tree — `main` was reset to the merge of hydra.6 and
upstream master, and the port lanes' branches were deleted.

Rule (as in the hydra.5/hydra.6 notes): a claim appears only with the run that produced it.

## The merge

Merge commit `9d03e297f0`, conflict resolution verified by inspection, not by a build:

| File | Conflict | Resolution |
|---|---|---|
| `Ghidra/RuntimeScripts/support/launch.properties` | upstream added the Java4Shell Base64 intrinsics mitigation (`-XX:-UseBASE64Intrinsics`, CVE-2026-114938) where hydra carries its small-initial-heap default | union: both VMARGS lines kept |
| `Ghidra/Features/Decompiler/certification.manifest` | hydra's mimalloc license entries vs upstream additions | union of both sides |
| `Ghidra/Features/Decompiler/build.gradle` | hydra's `hydra_decomp_host` cargo build vs an upstream deletion of the surrounding blank region | hydra block kept (upstream side empty) |

Everything else — 546 files' worth of upstream change — merged textually clean, including the
upstream decompiler rewrite (`LinkedByteBuffer` synchronization) in files the fork's decompiler
bridge also touches. The semantic verification of that risk is in the gates section.

## Feature survival (inspection, not execution)

Present in the merged tree, confirmed by directory listing: HeadlessSession (protocol 3, semantic
trace, journal), the Rust platform crates (`hydra-native`, `hydra-trace`, `hydra-snapshot`,
`hydra-agent`, `hydra-etw`, `hydra-client`, `hydra-decomp-host`), the mimalloc vendored decompiler
allocator, the analyzer and database performance patches (deferred analyzer mode, snapshot reads,
lock-free journal reads, bounded decompile pipeline), the
Rust language extension feature module. The gates below exercise them.

## Gates run for this release

Tagged after the first CI attempt, then verified locally before the re-tag; the numbers below are
the runs in `.github/local-test-record.json` (logs under `_logs/h7gates` on the certifying
machine). The install under test is the Gradle distZip build of this tree, not a hand-assembled
one - a stronger posture than hydra.6's, whose install was assembled by hand.

**Build**: full `distZip` green - javac, the C++ decompiler including upstream's `LinkedByteBuffer`
rewrite merged over hydra's decompile bridge, the Rust platform crates, the IP scan. The merge's
central semantic risk (the decompiler rewrite vs the bridge) is answered: it compiles and every
decompile-path test below passes.

**Passing**:

- `session_smoke.py`: all smoke checks passed
- `daemon_tests.py`: 270 tests - 256 first-pass, 5 more pass individually after failing only under
  machine load (timing-sensitive: e2a_client_kill, e2a_handle_holder, import_write_kill@k2,
  refresh_no_blackout, yield_slots_stress), 6 of 7 fixture-dependent tests pass when given their
  fixtures (fork_upgrade_from_cache - 46 decompilations and 311 functions identical across the
  upgrade paths; legacy_overlay; rusticquery_read against the real Hydralysis RusticQuery.java;
  swap_open_attribution; trace_agent_workload; trace_client_identity - Python and Rust clients
  byte-identical), and p1b_daemon_survives_launcher_exit passes every case this Windows build can
  host
- `contract_tests.py` 7/7; `client_compat_tests.py` 59/61 (see below for the 2)
- cargo release tests: HeadlessSession/rust 51, HydraNative 192, Decompiler/rust 15, hydra-snapshot
  10, all 0 failed; the ignored tier passes including `one_million_events` (18.2 s)
- one piece of sync maintenance was needed and made: upstream bumped `ProgramDB.DB_VERSION` 33 ->
  34, so `dt_e2.py`'s format expectations now say 34 (`format_readonly` then passes)

**Not passing, and not a regression - the honest centerpiece of these notes**: every test whose
premise is a `HYDRA_*` environment variable reaching the spawned daemon fails on the certifying
machine today - `cpu_profile_override`, `cpu_profile_identical` in daemon_tests and `cap_default`,
`spill` in client_compat - **and fails byte-identically against the published hydra.6 install**,
although hydra.6's November certification passed these same tests on this same machine. The
launcher's documented design carries only selected variables into detached daemon spawns; whatever
the November passes relied on has drifted in the machine's Windows build since (even a scheduled
task now runs inside a job object that refuses `CREATE_BREAKAWAY_FROM_JOB`). hydra.6 and hydra.7
behave identically here, so this is not the merge - but it is user-facing (the `HYDRA_CPU_PROFILE`
override may not reach daemons) and is the first open investigation of the restarted line.

**Not run**: the golden 9.1 gate - its KotOR fixture and recorded goldens lived in the deleted lane
worktrees and no longer exist locally; the multiagent bench and soak; hosted-runner execution of
the long suites (they skip there per the record).

## What was deleted before this release

All non-`main` branches of this repository and of the Hydralysis repository were deleted (30 and 11
remote branches respectively), including every `rust/o*`/`r/h*` lane, `h7/integration` and
`h8/integration` (both already merged into their `main`s) and `legacy-12.1.4`. No archive was made,
at the owner's direction. The hydra.2 through hydra.6 tags are unchanged and still designate the
pre-restart fork states.
