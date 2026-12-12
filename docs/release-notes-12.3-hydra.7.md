# Hydra Engine 12.3-hydra.7: release notes

Released 2026-12-12. Based on upstream Ghidra `master` (12.3 DEV) at commit `89a3e1f6f0` — 549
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
bridge also touches. Textually clean is not semantically verified: see "gates not run" below.

## Feature survival (inspection, not execution)

Present in the merged tree, confirmed by directory listing: HeadlessSession (protocol 3, semantic
trace, journal), the Rust platform crates (`hydra-native`, `hydra-trace`, `hydra-snapshot`,
`hydra-agent`, `hydra-etw`, `hydra-client`, `hydra-decomp-host`), the mimalloc vendored decompiler
allocator, the analyzer and database performance patches (deferred analyzer mode, snapshot reads,
lock-free journal reads, bounded decompile pipeline — all present as source; none re-tested), the
Rust language extension feature module.

## Gates run for this release

**None locally.** No gate suite, no smoke test, no build was run on this tree before tagging. The
merge correctness and the release build are verified only by what CI does with the tag. This is a
weaker verification posture than hydra.5/hydra.6 had (both recorded full local gate passes in these
files); it is recorded here so the difference is visible rather than implied.

Known semantic risks, unverified:

- The upstream decompiler `LinkedByteBuffer` change touches code paths hydra's decompile bridge and
  fragment/cap machinery build on. Whether the bridge still compiles and behaves identically is not
  established.
- Upstream `master` is a moving DEV line, not a stable upstream release; upstream's own breakage
  windows are inherited.
- The Rust platform crates pin a Rust toolchain in `rust/rust-toolchain.toml`; whether that pinned
  toolchain still builds against the merged tree is unverified locally.

## What was deleted before this release

All non-`main` branches of this repository and of the Hydralysis repository were deleted (30 and 11
remote branches respectively), including every `rust/o*`/`r/h*` lane, `h7/integration` and
`h8/integration` (both already merged into their `main`s) and `legacy-12.1.4`. No archive was made,
at the owner's direction. The hydra.2 through hydra.6 tags are unchanged and still designate the
pre-restart fork states.
