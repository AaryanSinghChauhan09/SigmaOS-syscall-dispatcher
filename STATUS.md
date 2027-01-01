# SigmaOS-syscall-dispatcher — Status

> **Last Inspected:** 2026-12-25 | **Component ID:** `sigmaos-syscall-dispatcher` | **License:** `GPL-3.0-or-later`

## 1. Current Working Status

- **Description:** Table-driven syscall routing — nr→handler dispatch, x86_64 table, audit hook
- **Working State**: Working — CLI verified end-to-end
- **Declared Maturity**: Beta
- **Test Evidence**: 8 tests green (register+dispatch, arg passthrough, ENOSYS unknown, duplicate reject, audit fires incl. ENOSYS records, errno passthrough, entries listing, syscall_name lookup); e2e: `demo --json` registers getpid/write/close, dispatches 4 calls → results 4242/6/0/-38 with enosys=1, ok=true; `names --filter uring` lists io_uring_setup/enter.
- **Next Milestone**: real handler backends (fs/net/process personality), per-syscall arg validation schemas, seccomp-rule compilation into allow/deny tables, compat (ia32/x32) nr tables
- **CI Workflows**: scaffold workflows present; candidate for `cargo test` matrix
- **Git State**: Local commit; GitHub repo creation pending (rate limit)

## 2. What's implemented

`dispatch` (~330 x86_64 `nr` constants 0–462 + `syscall_name()` lookup; `Dispatcher` BTreeMap table; `register`/`register_fn`/`set_audit`/`dispatch`/`entries`/`name_of`; ENOSYS=-38, dispatches/enosys counters; `AuditRecord` serde type) · CLI `names`/`demo` with `--filter`/`--json`.

## 3. Architecture

Single mechanism-only module; handlers are `Arc<dyn Fn>` — no unsafe, no real syscall execution, deterministic for tests.

## 4. Honest limits & scope split

Dispatch/routing layer only — no syscall execution, registers, or personality emulation. Distinct from published `SigmaOS-seccomp` (BPF policy filtering) — this owns the nr→handler table and audit records. Compat ABI tables (ia32/x32) are a next milestone.

<!-- sigmaos-whats-next:begin -->

## What's next

- **Declared maturity:** `Beta`
- **Next milestone:** real handler backends, arg validation schemas, seccomp-rule compilation, compat ABI tables
- **Test evidence:** 8 tests green; CLI e2e verified (demo dispatch sequence with ENOSYS, names --filter)
- Declared next milestone: real handler backends, arg validation schemas, seccomp-rule compilation, compat ABI tables
- Harden edge cases, extend differential tests against the reference behavior, and wire the component into the ISO image / dependent suites.
- Agent entry points: `AGENTS.md` (rules), `STATUS.md` (current state + fleet connections), `COMPONENT.toml` (contract), `wiki/` (full docs).

<!-- sigmaos-whats-next:end -->
