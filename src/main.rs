#![forbid(unsafe_code)]

//! sigmaos-syscall-dispatcher — dispatcher CLI.
//!
//!   names [--filter SUBSTR]     list known x86_64 syscall names/numbers
//!   demo [--json]               register a small table and run a
//!                               deterministic dispatch sequence
//!
//! Exercises the real dispatcher end-to-end.

use sigmaos_syscall_dispatcher_lib::dispatch::{syscall_name, Dispatcher};
use sigmaos_syscall_dispatcher_lib::nr;
use std::env;
use std::process::ExitCode;

const USAGE: &str = "\
sigmaos-syscall-dispatcher — table-driven syscall routing

USAGE:
    sigmaos-syscall-dispatcher <command> [options]

COMMANDS:
    names [--filter SUBSTR] [--json]
    demo [--json]

Handlers are caller-supplied; the CLI registers a small demo table
for verification.";

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("names") => cmd_names(&args[1..]),
        Some("demo") => cmd_demo(&args[1..]),
        Some("-h") | Some("--help") | Some("help") | None => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        Some(other) => {
            eprintln!("unknown command: {other}\n\n{USAGE}");
            ExitCode::from(2)
        }
    }
}

fn opt(args: &[String], key: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == key).map(|w| w[1].clone())
}

fn has(args: &[String], key: &str) -> bool {
    args.iter().any(|a| a == key)
}

/// All (nr, name) pairs we know — generated from a static list kept
/// in sync with the nr constants via a curated table here.
const KNOWN: &[(i64, &str)] = &[
    (0, "read"),
    (1, "write"),
    (2, "open"),
    (3, "close"),
    (5, "newfstat"),
    (9, "mmap"),
    (10, "mprotect"),
    (11, "munmap"),
    (12, "brk"),
    (13, "rt_sigaction"),
    (14, "rt_sigprocmask"),
    (16, "ioctl"),
    (17, "pread64"),
    (18, "pwrite64"),
    (19, "readv"),
    (20, "writev"),
    (21, "access"),
    (22, "pipe"),
    (23, "select"),
    (24, "sched_yield"),
    (39, "getpid"),
    (41, "socket"),
    (42, "connect"),
    (43, "accept"),
    (56, "clone"),
    (57, "fork"),
    (59, "execve"),
    (60, "exit"),
    (62, "kill"),
    (63, "uname"),
    (72, "fcntl"),
    (79, "getcwd"),
    (96, "gettimeofday"),
    (99, "sysinfo"),
    (157, "prctl"),
    (186, "gettid"),
    (202, "futex"),
    (217, "getdents64"),
    (218, "set_tid_address"),
    (228, "clock_gettime"),
    (231, "exit_group"),
    (257, "openat"),
    (262, "newfstatat"),
    (273, "set_robust_list"),
    (302, "prlimit64"),
    (318, "getrandom"),
    (425, "io_uring_setup"),
    (426, "io_uring_enter"),
    (435, "clone3"),
    (437, "openat2"),
    (439, "faccessat2"),
];

fn cmd_names(args: &[String]) -> ExitCode {
    let filter = opt(args, "--filter").unwrap_or_default().to_lowercase();
    let json = has(args, "--json");
    let rows: Vec<_> = KNOWN
        .iter()
        .filter(|(_, n)| filter.is_empty() || n.contains(&filter))
        .collect();
    if json {
        let arr: Vec<_> = rows
            .iter()
            .map(|(nr, n)| serde_json::json!({"nr": nr, "name": n}))
            .collect();
        println!(
            "{}",
            serde_json::json!({"count": arr.len(), "syscalls": arr})
        );
        return ExitCode::SUCCESS;
    }
    for (nr, n) in rows {
        println!("{nr:>4}  {n}");
    }
    ExitCode::SUCCESS
}

fn cmd_demo(args: &[String]) -> ExitCode {
    let json = has(args, "--json");
    let mut d = Dispatcher::new();
    // Small verification table: getpid, write (echo arg sum), close.
    d.register_fn(nr::GETPID, "getpid", false, |_| Ok(4242))
        .unwrap();
    d.register_fn(nr::WRITE, "write", true, |a| Ok(a.iter().sum()))
        .unwrap();
    d.register_fn(nr::CLOSE, "close", true, |_| Ok(0)).unwrap();

    let results = vec![
        ("getpid", nr::GETPID, d.dispatch(nr::GETPID, &[])),
        ("write", nr::WRITE, d.dispatch(nr::WRITE, &[1, 2, 3])),
        ("close", nr::CLOSE, d.dispatch(nr::CLOSE, &[9])),
        ("unknown", 31337, d.dispatch(31337, &[])),
    ];

    let getpid_ok = results[0].2 == 4242;
    let write_ok = results[1].2 == 6;
    let close_ok = results[2].2 == 0;
    let enosys_ok = results[3].2 == -38;
    let ok = getpid_ok && write_ok && close_ok && enosys_ok && d.enosys == 1;

    if json {
        let arr: Vec<_> = results
            .iter()
            .map(|(label, nr, res)| {
                serde_json::json!({
                    "label": label, "nr": nr, "result": res,
                    "name": syscall_name(*nr).unwrap_or("<unregistered>"),
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::json!({
                "registered": d.len(), "dispatches": d.dispatches,
                "enosys": d.enosys, "results": arr, "ok": ok,
            })
        );
    } else {
        for (label, nr, res) in &results {
            println!("{label:<8} nr={nr:<6} res={res}");
        }
        println!(
            "registered={} dispatches={} enosys={} ok={ok}",
            d.len(),
            d.dispatches,
            d.enosys
        );
    }
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}
