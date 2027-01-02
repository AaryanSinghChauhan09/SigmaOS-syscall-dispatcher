# SigmaOS-syscall-dispatcher

Table-driven syscall routing: x86_64 nr table, handler dispatch, ENOSYS semantics, per-call audit hook

**Status:** Beta · stability `beta` · rust · GPL-3.0-or-later

## Component Contract

- **Provides:** `syscall-table`, `syscall-dispatch`, `syscall-audit`
- **Depends on:** none declared
- **Test evidence:** `8 tests green; CLI e2e verified (demo dispatch sequence with ENOSYS, names --filter)`
- **Next milestone:** real handler backends, arg validation schemas, seccomp-rule compilation, compat ABI tables

## Modules

- `dispatch`

## Overview

Table-driven syscall routing for SigmaOS — the mechanism layer that
maps a syscall number to a handler, validates arguments, and returns
results or errnos.

- **Category:** Kernel
- **Engine:** syscall-dispatcher
- **Tier:** 2
- **Language:** Rust
- **Provides:** syscall table, dispatch, audit hook

## What it does

- **x86_64 syscall table** — ~330 `nr` constants covering the full
  modern x86_64 syscall range (0–462), plus `syscall_name()`
  canonical-name lookup.
- **`Dispatcher`** — `BTreeMap`-backed nr→`Entry` table; handlers are
  `Arc<dyn Fn(&[i64]) -> SysResult>` closures (mechanism, not policy —
  callers supply real behavior).
- **Dispatch semantics** — up to 6 args passed through; handler
  `Ok(v)`/`Err(-errno)` passthrough; unregistered numbers return
  `-ENOSYS` (-38) and bump the `enosys` counter; `dispatches` counter
  for stats.
- **Audit hook** — optional `set_audit` callback receives an
  `AuditRecord { nr, name, args, result }` per dispatch (including
  ENOSYS), enabling syscall auditing/tracing consumers.
- Duplicate registration rejected; `entries()`/`name_of()`/`len()`
  introspection.

## CLI

```sh
sigmaos-syscall-dispatcher names --filter uring   # list known syscalls
sigmaos-syscall-dispatcher demo --json            # verify dispatch end-to-end
```

## Honest limits

Model/dispatch layer only — **no real syscall execution**, no register
state, no userspace/kernel transition. Seccomp-style *policy*
filtering is `SigmaOS-seccomp` (published); this owns nr→handler
routing and auditing. Handlers are injected; a kernel-personality or
emulation layer maps them onto real operations.

## Build & Test

```sh
cargo build
cargo test
cargo clippy --all-targets --all-features -- -D warnings
cargo fmt --all -- --check
```

Part of the [SigmaOS](https://github.com/AaryanSinghChauhan09/SigmaOS)
multi-repository component ecosystem.

## License

GPL-3.0-or-later — see [LICENSE](../LICENSE).

## See Also

- [SigmaOS](https://github.com/AaryanSinghChauhan09/SigmaOS) — fleet connector & registry
- [SigmaOS-meta](https://github.com/AaryanSinghChauhan09/SigmaOS-meta) — fleet status & agent guide
- [SigmaOS-ISO](https://github.com/AaryanSinghChauhan09/SigmaOS-ISO) — bootable images + installers

## Links

- [Repository](https://github.com/AaryanSinghChauhan09/SigmaOS-syscall-dispatcher)
- [README](../README.md) · [AGENTS](../AGENTS.md) · [COMPONENT.toml](../COMPONENT.toml)
- [SigmaOS Fleet Registry](https://github.com/AaryanSinghChauhan09/SigmaOS)
- [SigmaOS Documentation](https://github.com/AaryanSinghChauhan09/SigmaOS/wiki)
