# SigmaOS-syscall-dispatcher

Syscall dispatch layer — syscall table routing, user-space request validation, per-call handler dispatch (Linux syscall-inspired)

## Overview

`SigmaOS-syscall-dispatcher` is a SigmaOS component repository (tier 2, Scaffold maturity).
It follows the fleet-wide engineering principles: single responsibility,
fail-fast errors, secure defaults, AAA-tested code, and SigmaOS identity
only. See `COMPONENT.toml` for the component contract and `STATUS.md` for
the current implementation state.
