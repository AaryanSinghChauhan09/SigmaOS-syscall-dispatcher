//! SigmaOS-syscall-dispatcher — table-driven syscall routing.
//!
//! [`dispatch`] provides the `Dispatcher`: a syscall-number → handler
//! table with x86_64 number constants, canonical name lookup, errno
//! passthrough, ENOSYS for unregistered numbers, and an optional
//! per-dispatch audit hook.
//!
//! Mechanism only — handlers are caller-supplied closures; nothing
//! here executes real syscalls or touches registers.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod dispatch;

pub use dispatch::nr;
pub use dispatch::{
    syscall_name, AuditRecord, DispatchError, DispatchResult, Dispatcher, Entry, Handler, SysResult,
};
