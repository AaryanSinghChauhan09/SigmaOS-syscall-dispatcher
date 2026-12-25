//! Syscall dispatcher — table-driven syscall routing.
//!
//! Models the kernel's syscall entry path: a syscall number indexes a
//! table of handlers; each handler receives the argument registers
//! and returns a result or errno. Supports x86_64 syscall numbers,
//! handler metadata (name, flags), an optional audit hook fired per
//! dispatch, and deterministic ENOSYS for unregistered numbers.
//!
//! Mechanism only — handlers are caller-supplied closures; nothing
//! here executes real syscalls.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;

/// Syscall result: non-negative value or negated errno.
pub type SysResult = Result<i64, i64>;

/// A syscall handler: receives up to 6 args, returns SysResult.
pub type Handler = Arc<dyn Fn(&[i64]) -> SysResult + Send + Sync>;

/// Audit hook signature.
pub type AuditHook = Arc<dyn Fn(&AuditRecord) + Send + Sync>;

/// Audit record emitted per dispatch.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditRecord {
    /// Syscall number.
    pub nr: i64,
    /// Handler name (or "<unregistered>").
    pub name: String,
    /// Arguments.
    pub args: Vec<i64>,
    /// Result value or negated errno.
    pub result: i64,
}

/// Handler metadata.
#[derive(Clone)]
pub struct Entry {
    /// Human-readable syscall name.
    pub name: &'static str,
    /// Handler.
    pub handler: Handler,
    /// Whether the syscall mutates state (informational).
    pub mutates: bool,
}

/// Errors building/using the dispatcher.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DispatchError {
    /// Syscall number out of range.
    #[error("syscall number {0} out of range (0..={1})")]
    BadNr(i64, i64),
    /// Duplicate registration.
    #[error("syscall {0} already registered")]
    Duplicate(i64),
}

/// Result alias.
pub type DispatchResult<T> = Result<T, DispatchError>;

/// A registered syscall table + dispatcher.
#[derive(Default)]
pub struct Dispatcher {
    table: BTreeMap<i64, Entry>,
    audit: Option<AuditHook>,
    /// Count of dispatches (stats).
    pub dispatches: u64,
    /// Count of ENOSYS results.
    pub enosys: u64,
}

impl std::fmt::Debug for Dispatcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Dispatcher")
            .field("entries", &self.table.len())
            .field("dispatches", &self.dispatches)
            .field("enosys", &self.enosys)
            .finish()
    }
}

/// Well-known x86_64 syscall numbers (subset used by SigmaOS).
pub mod nr {
    /// read
    pub const READ: i64 = 0;
    /// write
    pub const WRITE: i64 = 1;
    /// open
    pub const OPEN: i64 = 2;
    /// close
    pub const CLOSE: i64 = 3;
    /// stat
    pub const NEWFSTAT: i64 = 5;
    /// mmap
    pub const MMAP: i64 = 9;
    /// mprotect
    pub const MPROTECT: i64 = 10;
    /// munmap
    pub const MUNMAP: i64 = 11;
    /// brk
    pub const BRK: i64 = 12;
    /// rt_sigaction
    pub const RT_SIGACTION: i64 = 13;
    /// rt_sigprocmask
    pub const RT_SIGPROCMASK: i64 = 14;
    /// ioctl
    pub const IOCTL: i64 = 16;
    /// pread64
    pub const PREAD64: i64 = 17;
    /// pwrite64
    pub const PWRITE64: i64 = 18;
    /// readv
    pub const READV: i64 = 19;
    /// writev
    pub const WRITEV: i64 = 20;
    /// access
    pub const ACCESS: i64 = 21;
    /// pipe
    pub const PIPE: i64 = 22;
    /// select
    pub const SELECT: i64 = 23;
    /// sched_yield
    pub const SCHED_YIELD: i64 = 24;
    /// mremap
    pub const MREMAP: i64 = 25;
    /// msync
    pub const MSYNC: i64 = 26;
    /// mincore
    pub const MINCORE: i64 = 27;
    /// madvise
    pub const MADVISE: i64 = 28;
    /// shmget
    pub const SHMGET: i64 = 29;
    /// dup
    pub const DUP: i64 = 32;
    /// dup2
    pub const DUP2: i64 = 33;
    /// nanosleep
    pub const NANOSLEEP: i64 = 35;
    /// getpid
    pub const GETPID: i64 = 39;
    /// socket
    pub const SOCKET: i64 = 41;
    /// connect
    pub const CONNECT: i64 = 42;
    /// accept
    pub const ACCEPT: i64 = 43;
    /// sendto
    pub const SENDTO: i64 = 44;
    /// recvfrom
    pub const RECVFROM: i64 = 45;
    /// bind
    pub const BIND: i64 = 49;
    /// listen
    pub const LISTEN: i64 = 50;
    /// getsockname
    pub const GETSOCKNAME: i64 = 51;
    /// getpeername
    pub const GETPEERNAME: i64 = 52;
    /// socketpair
    pub const SOCKETPAIR: i64 = 53;
    /// setsockopt
    pub const SETSOCKOPT: i64 = 54;
    /// getsockopt
    pub const GETSOCKOPT: i64 = 55;
    /// clone
    pub const CLONE: i64 = 56;
    /// fork
    pub const FORK: i64 = 57;
    /// execve
    pub const EXECVE: i64 = 59;
    /// exit
    pub const EXIT: i64 = 60;
    /// wait4
    pub const WAIT4: i64 = 61;
    /// kill
    pub const KILL: i64 = 62;
    /// uname
    pub const UNAME: i64 = 63;
    /// fcntl
    pub const FCNTL: i64 = 72;
    /// flock
    pub const FLOCK: i64 = 73;
    /// fsync
    pub const FSYNC: i64 = 74;
    /// fdatasync
    pub const FDATASYNC: i64 = 75;
    /// truncate
    pub const TRUNCATE: i64 = 76;
    /// ftruncate
    pub const FTRUNCATE: i64 = 77;
    /// getdents
    pub const GETDENTS: i64 = 78;
    /// getcwd
    pub const GETCWD: i64 = 79;
    /// chdir
    pub const CHDIR: i64 = 80;
    /// fchdir
    pub const FCHDIR: i64 = 81;
    /// rename
    pub const RENAME: i64 = 82;
    /// mkdir
    pub const MKDIR: i64 = 83;
    /// rmdir
    pub const RMDIR: i64 = 84;
    /// creat
    pub const CREAT: i64 = 85;
    /// link
    pub const LINK: i64 = 86;
    /// unlink
    pub const UNLINK: i64 = 87;
    /// symlink
    pub const SYMLINK: i64 = 88;
    /// readlink
    pub const READLINK: i64 = 89;
    /// chmod
    pub const CHMOD: i64 = 90;
    /// fchmod
    pub const FCHMOD: i64 = 91;
    /// chown
    pub const CHOWN: i64 = 92;
    /// fchown
    pub const FCHOWN: i64 = 93;
    /// umask
    pub const UMASK: i64 = 95;
    /// gettimeofday
    pub const GETTIMEOFDAY: i64 = 96;
    /// getrlimit
    pub const GETRLIMIT: i64 = 97;
    /// getrusage
    pub const GETRUSAGE: i64 = 98;
    /// sysinfo
    pub const SYSINFO: i64 = 99;
    /// times
    pub const TIMES: i64 = 100;
    /// ptrace
    pub const PTRACE: i64 = 101;
    /// getuid
    pub const GETUID: i64 = 102;
    /// syslog
    pub const SYSLOG: i64 = 103;
    /// getgid
    pub const GETGID: i64 = 104;
    /// setuid
    pub const SETUID: i64 = 105;
    /// setgid
    pub const SETGID: i64 = 106;
    /// geteuid
    pub const GETEUID: i64 = 107;
    /// getegid
    pub const GETEGID: i64 = 108;
    /// setpgid
    pub const SETPGID: i64 = 109;
    /// getppid
    pub const GETPPID: i64 = 110;
    /// getsid
    pub const GETSID: i64 = 124;
    /// sigaltstack
    pub const SIGALTSTACK: i64 = 131;
    /// utime
    pub const UTIME: i64 = 132;
    /// mknod
    pub const MKNOD: i64 = 133;
    /// uselib
    pub const USELIB: i64 = 134;
    /// personality
    pub const PERSONALITY: i64 = 135;
    /// ustat
    pub const USTAT: i64 = 136;
    /// statfs
    pub const STATFS: i64 = 137;
    /// fstatfs
    pub const FSTATFS: i64 = 138;
    /// sysfs
    pub const SYSFS: i64 = 139;
    /// getpriority
    pub const GETPRIORITY: i64 = 140;
    /// setpriority
    pub const SETPRIORITY: i64 = 141;
    /// sched_setparam
    pub const SCHED_SETPARAM: i64 = 142;
    /// sched_getparam
    pub const SCHED_GETPARAM: i64 = 143;
    /// sched_setscheduler
    pub const SCHED_SETSCHEDULER: i64 = 144;
    /// sched_getscheduler
    pub const SCHED_GETSCHEDULER: i64 = 145;
    /// sched_get_priority_max
    pub const SCHED_GET_PRIORITY_MAX: i64 = 146;
    /// sched_get_priority_min
    pub const SCHED_GET_PRIORITY_MIN: i64 = 147;
    /// sched_rr_get_interval
    pub const SCHED_RR_GET_INTERVAL: i64 = 148;
    /// mlock
    pub const MLOCK: i64 = 149;
    /// munlock
    pub const MUNLOCK: i64 = 150;
    /// mlockall
    pub const MLOCKALL: i64 = 151;
    /// munlockall
    pub const MUNLOCKALL: i64 = 152;
    /// vhangup
    pub const VHANGUP: i64 = 153;
    /// modify_ldt
    pub const MODIFY_LDT: i64 = 154;
    /// pivot_root
    pub const PIVOT_ROOT: i64 = 155;
    /// _sysctl
    pub const _SYSCTL: i64 = 156;
    /// prctl
    pub const PRCTL: i64 = 157;
    /// arch_prctl
    pub const ARCH_PRCTL: i64 = 158;
    /// adjtimex
    pub const ADJTIMEX: i64 = 159;
    /// setrlimit
    pub const SETRLIMIT: i64 = 160;
    /// chroot
    pub const CHROOT: i64 = 161;
    /// sync
    pub const SYNC: i64 = 162;
    /// acct
    pub const ACCT: i64 = 163;
    /// settimeofday
    pub const SETTIMEOFDAY: i64 = 164;
    /// mount
    pub const MOUNT: i64 = 165;
    /// umount2
    pub const UMOUNT2: i64 = 166;
    /// swapon
    pub const SWAPON: i64 = 167;
    /// swapoff
    pub const SWAPOFF: i64 = 168;
    /// reboot
    pub const REBOOT: i64 = 169;
    /// sethostname
    pub const SETHOSTNAME: i64 = 170;
    /// setdomainname
    pub const SETDOMAINNAME: i64 = 171;
    /// iopl
    pub const IOPL: i64 = 172;
    /// ioperm
    pub const IOPERM: i64 = 173;
    /// create_module
    pub const CREATE_MODULE: i64 = 174;
    /// init_module
    pub const INIT_MODULE: i64 = 175;
    /// delete_module
    pub const DELETE_MODULE: i64 = 176;
    /// get_kernel_syms
    pub const GET_KERNEL_SYMS: i64 = 177;
    /// query_module
    pub const QUERY_MODULE: i64 = 178;
    /// quotactl
    pub const QUOTACTL: i64 = 179;
    /// nfsservctl
    pub const NFSSERVCTL: i64 = 180;
    /// getpmsg
    pub const GETPMSG: i64 = 181;
    /// putpmsg
    pub const PUTPMSG: i64 = 182;
    /// afs_syscall
    pub const AFS_SYSCALL: i64 = 183;
    /// tuxcall
    pub const TUXCALL: i64 = 184;
    /// security
    pub const SECURITY: i64 = 185;
    /// gettid
    pub const GETTID: i64 = 186;
    /// readahead
    pub const READAHEAD: i64 = 187;
    /// setxattr
    pub const SETXATTR: i64 = 188;
    /// lsetxattr
    pub const LSETXATTR: i64 = 189;
    /// fsetxattr
    pub const FSETXATTR: i64 = 190;
    /// getxattr
    pub const GETXATTR: i64 = 191;
    /// lgetxattr
    pub const LGETXATTR: i64 = 192;
    /// fgetxattr
    pub const FGETXATTR: i64 = 193;
    /// listxattr
    pub const LISTXATTR: i64 = 194;
    /// llistxattr
    pub const LLISTXATTR: i64 = 195;
    /// flistxattr
    pub const FLISTXATTR: i64 = 196;
    /// removexattr
    pub const REMOVEXATTR: i64 = 197;
    /// lremovexattr
    pub const LREMOVEXATTR: i64 = 198;
    /// fremovexattr
    pub const FREMOVEXATTR: i64 = 199;
    /// tkill
    pub const TKILL: i64 = 200;
    /// time
    pub const TIME: i64 = 201;
    /// futex
    pub const FUTEX: i64 = 202;
    /// sched_setaffinity
    pub const SCHED_SETAFFINITY: i64 = 203;
    /// sched_getaffinity
    pub const SCHED_GETAFFINITY: i64 = 204;
    /// set_thread_area
    pub const SET_THREAD_AREA: i64 = 205;
    /// io_setup
    pub const IO_SETUP: i64 = 206;
    /// io_destroy
    pub const IO_DESTROY: i64 = 207;
    /// io_getevents
    pub const IO_GETEVENTS: i64 = 208;
    /// io_submit
    pub const IO_SUBMIT: i64 = 209;
    /// io_cancel
    pub const IO_CANCEL: i64 = 210;
    /// get_thread_area
    pub const GET_THREAD_AREA: i64 = 211;
    /// lookup_dcookie
    pub const LOOKUP_DCOOKIE: i64 = 212;
    /// epoll_create
    pub const EPOLL_CREATE: i64 = 213;
    /// epoll_ctl_old
    pub const EPOLL_CTL_OLD: i64 = 214;
    /// epoll_wait_old
    pub const EPOLL_WAIT_OLD: i64 = 215;
    /// remap_file_pages
    pub const REMAP_FILE_PAGES: i64 = 216;
    /// getdents64
    pub const GETDENTS64: i64 = 217;
    /// set_tid_address
    pub const SET_TID_ADDRESS: i64 = 218;
    /// restart_syscall
    pub const RESTART_SYSCALL: i64 = 219;
    /// semtimedop
    pub const SEMTIMEDOP: i64 = 220;
    /// fadvise64
    pub const FADVISE64: i64 = 221;
    /// timer_create
    pub const TIMER_CREATE: i64 = 222;
    /// timer_settime
    pub const TIMER_SETTIME: i64 = 223;
    /// timer_gettime
    pub const TIMER_GETTIME: i64 = 224;
    /// timer_getoverrun
    pub const TIMER_GETOVERRUN: i64 = 225;
    /// timer_delete
    pub const TIMER_DELETE: i64 = 226;
    /// clock_settime
    pub const CLOCK_SETTIME: i64 = 227;
    /// clock_gettime
    pub const CLOCK_GETTIME: i64 = 228;
    /// clock_getres
    pub const CLOCK_GETRES: i64 = 229;
    /// clock_nanosleep
    pub const CLOCK_NANOSLEEP: i64 = 230;
    /// exit_group
    pub const EXIT_GROUP: i64 = 231;
    /// epoll_wait
    pub const EPOLL_WAIT: i64 = 232;
    /// epoll_ctl
    pub const EPOLL_CTL: i64 = 233;
    /// tgkill
    pub const TGKILL: i64 = 234;
    /// utimes
    pub const UTIMES: i64 = 235;
    /// vserver
    pub const VSERVER: i64 = 236;
    /// mbind
    pub const MBIND: i64 = 237;
    /// set_mempolicy
    pub const SET_MEMPOLICY: i64 = 238;
    /// get_mempolicy
    pub const GET_MEMPOLICY: i64 = 239;
    /// mq_open
    pub const MQ_OPEN: i64 = 240;
    /// mq_unlink
    pub const MQ_UNLINK: i64 = 241;
    /// mq_timedsend
    pub const MQ_TIMEDSEND: i64 = 242;
    /// mq_timedreceive
    pub const MQ_TIMEDRECEIVE: i64 = 243;
    /// mq_notify
    pub const MQ_NOTIFY: i64 = 244;
    /// mq_getsetattr
    pub const MQ_GETSETATTR: i64 = 245;
    /// kexec_load
    pub const KEXEC_LOAD: i64 = 246;
    /// waitid
    pub const WAITID: i64 = 247;
    /// add_key
    pub const ADD_KEY: i64 = 248;
    /// request_key
    pub const REQUEST_KEY: i64 = 249;
    /// keyctl
    pub const KEYCTL: i64 = 250;
    /// ioprio_set
    pub const IOPRIO_SET: i64 = 251;
    /// ioprio_get
    pub const IOPRIO_GET: i64 = 252;
    /// inotify_init
    pub const INOTIFY_INIT: i64 = 253;
    /// inotify_add_watch
    pub const INOTIFY_ADD_WATCH: i64 = 254;
    /// inotify_rm_watch
    pub const INOTIFY_RM_WATCH: i64 = 255;
    /// migrate_pages
    pub const MIGRATE_PAGES: i64 = 256;
    /// openat
    pub const OPENAT: i64 = 257;
    /// mkdirat
    pub const MKDIRAT: i64 = 258;
    /// mknodat
    pub const MKNODAT: i64 = 259;
    /// fchownat
    pub const FCHOWNAT: i64 = 260;
    /// futimesat
    pub const FUTIMESAT: i64 = 261;
    /// newfstatat
    pub const NEWFSTATAT: i64 = 262;
    /// unlinkat
    pub const UNLINKAT: i64 = 263;
    /// renameat
    pub const RENAMEAT: i64 = 264;
    /// linkat
    pub const LINKAT: i64 = 265;
    /// symlinkat
    pub const SYMLINKAT: i64 = 266;
    /// readlinkat
    pub const READLINKAT: i64 = 267;
    /// fchmodat
    pub const FCHMODAT: i64 = 268;
    /// faccessat
    pub const FACCESSAT: i64 = 269;
    /// pselect6
    pub const PSELECT6: i64 = 270;
    /// ppoll
    pub const PPOLL: i64 = 271;
    /// unshare
    pub const UNSHARE: i64 = 272;
    /// set_robust_list
    pub const SET_ROBUST_LIST: i64 = 273;
    /// get_robust_list
    pub const GET_ROBUST_LIST: i64 = 274;
    /// splice
    pub const SPLICE: i64 = 275;
    /// tee
    pub const TEE: i64 = 276;
    /// sync_file_range
    pub const SYNC_FILE_RANGE: i64 = 277;
    /// vmsplice
    pub const VMSPLICE: i64 = 278;
    /// move_pages
    pub const MOVE_PAGES: i64 = 279;
    /// utimensat
    pub const UTIMENSAT: i64 = 280;
    /// epoll_pwait
    pub const EPOLL_PWAIT: i64 = 281;
    /// signalfd
    pub const SIGNALFD: i64 = 282;
    /// timerfd_create
    pub const TIMERFD_CREATE: i64 = 283;
    /// eventfd
    pub const EVENTFD: i64 = 284;
    /// fallocate
    pub const FALLOCATE: i64 = 285;
    /// timerfd_settime
    pub const TIMERFD_SETTIME: i64 = 286;
    /// timerfd_gettime
    pub const TIMERFD_GETTIME: i64 = 287;
    /// accept4
    pub const ACCEPT4: i64 = 288;
    /// signalfd4
    pub const SIGNALFD4: i64 = 289;
    /// eventfd2
    pub const EVENTFD2: i64 = 290;
    /// epoll_create1
    pub const EPOLL_CREATE1: i64 = 291;
    /// dup3
    pub const DUP3: i64 = 292;
    /// pipe2
    pub const PIPE2: i64 = 293;
    /// inotify_init1
    pub const INOTIFY_INIT1: i64 = 294;
    /// preadv
    pub const PREADV: i64 = 295;
    /// pwritev
    pub const PWRITEV: i64 = 296;
    /// rt_tgsigqueueinfo
    pub const RT_TGSIGQUEUEINFO: i64 = 297;
    /// perf_event_open
    pub const PERF_EVENT_OPEN: i64 = 298;
    /// recvmmsg
    pub const RECVMMSG: i64 = 299;
    /// fanotify_init
    pub const FANOTIFY_INIT: i64 = 300;
    /// fanotify_mark
    pub const FANOTIFY_MARK: i64 = 301;
    /// prlimit64
    pub const PRLIMIT64: i64 = 302;
    /// name_to_handle_at
    pub const NAME_TO_HANDLE_AT: i64 = 303;
    /// open_by_handle_at
    pub const OPEN_BY_HANDLE_AT: i64 = 304;
    /// clock_adjtime
    pub const CLOCK_ADJTIME: i64 = 305;
    /// syncfs
    pub const SYNCFS: i64 = 306;
    /// sendmmsg
    pub const SENDMMSG: i64 = 307;
    /// setns
    pub const SETNS: i64 = 308;
    /// getcpu
    pub const GETCPU: i64 = 309;
    /// process_vm_readv
    pub const PROCESS_VM_READV: i64 = 310;
    /// process_vm_writev
    pub const PROCESS_VM_WRITEV: i64 = 311;
    /// kcmp
    pub const KCMP: i64 = 312;
    /// finit_module
    pub const FINIT_MODULE: i64 = 313;
    /// sched_setattr
    pub const SCHED_SETATTR: i64 = 314;
    /// sched_getattr
    pub const SCHED_GETATTR: i64 = 315;
    /// renameat2
    pub const RENAMEAT2: i64 = 316;
    /// seccomp
    pub const SECCOMP: i64 = 317;
    /// getrandom
    pub const GETRANDOM: i64 = 318;
    /// memfd_create
    pub const MEMFD_CREATE: i64 = 319;
    /// kexec_file_load
    pub const KEXEC_FILE_LOAD: i64 = 320;
    /// bpf
    pub const BPF: i64 = 321;
    /// execveat
    pub const EXECVEAT: i64 = 322;
    /// userfaultfd
    pub const USERFAULTFD: i64 = 323;
    /// membarrier
    pub const MEMBARRIER: i64 = 324;
    /// mlock2
    pub const MLOCK2: i64 = 325;
    /// copy_file_range
    pub const COPY_FILE_RANGE: i64 = 326;
    /// preadv2
    pub const PREADV2: i64 = 327;
    /// pwritev2
    pub const PWRITEV2: i64 = 328;
    /// pkey_mprotect
    pub const PKEY_MPROTECT: i64 = 329;
    /// pkey_alloc
    pub const PKEY_ALLOC: i64 = 330;
    /// pkey_free
    pub const PKEY_FREE: i64 = 331;
    /// statx
    pub const STATX: i64 = 332;
    /// io_pgetevents
    pub const IO_PGETEVENTS: i64 = 333;
    /// rseq
    pub const RSEQ: i64 = 334;
    /// pidfd_send_signal
    pub const PIDFD_SEND_SIGNAL: i64 = 424;
    /// io_uring_setup
    pub const IO_URING_SETUP: i64 = 425;
    /// io_uring_enter
    pub const IO_URING_ENTER: i64 = 426;
    /// io_uring_register
    pub const IO_URING_REGISTER: i64 = 427;
    /// open_tree
    pub const OPEN_TREE: i64 = 428;
    /// move_mount
    pub const MOVE_MOUNT: i64 = 429;
    /// fsopen
    pub const FSOPEN: i64 = 430;
    /// fsconfig
    pub const FSCONFIG: i64 = 431;
    /// fsmount
    pub const FSMOUNT: i64 = 432;
    /// fspick
    pub const FSPICK: i64 = 433;
    /// pidfd_open
    pub const PIDFD_OPEN: i64 = 434;
    /// clone3
    pub const CLONE3: i64 = 435;
    /// close_range
    pub const CLOSE_RANGE: i64 = 436;
    /// openat2
    pub const OPENAT2: i64 = 437;
    /// pidfd_getfd
    pub const PIDFD_GETFD: i64 = 438;
    /// faccessat2
    pub const FACCESSAT2: i64 = 439;
    /// process_madvise
    pub const PROCESS_MADVISE: i64 = 440;
    /// epoll_pwait2
    pub const EPOLL_PWAIT2: i64 = 441;
    /// mount_setattr
    pub const MOUNT_SETATTR: i64 = 442;
    /// quotactl_fd
    pub const QUOTACTL_FD: i64 = 443;
    /// landlock_create_ruleset
    pub const LANDLOCK_CREATE_RULESET: i64 = 444;
    /// landlock_add_rule
    pub const LANDLOCK_ADD_RULE: i64 = 445;
    /// landlock_restrict_self
    pub const LANDLOCK_RESTRICT_SELF: i64 = 446;
    /// memfd_secret
    pub const MEMFD_SECRET: i64 = 447;
    /// process_mrelease
    pub const PROCESS_MRELEASE: i64 = 448;
    /// futex_waitv
    pub const FUTEX_WAITV: i64 = 449;
    /// set_mempolicy_home_node
    pub const SET_MEMPOLICY_HOME_NODE: i64 = 450;
    /// cachestat
    pub const CACHESTAT: i64 = 451;
    /// fchmodat2
    pub const FCHMODAT2: i64 = 452;
    /// map_shadow_stack
    pub const MAP_SHADOW_STACK: i64 = 453;
    /// futex_wake
    pub const FUTEX_WAKE: i64 = 454;
    /// futex_wait
    pub const FUTEX_WAIT: i64 = 455;
    /// futex_requeue
    pub const FUTEX_REQUEUE: i64 = 456;
    /// statmount
    pub const STATMOUNT: i64 = 457;
    /// listmount
    pub const LISTMOUNT: i64 = 458;
    /// lsm_get_self_attr
    pub const LSM_GET_SELF_ATTR: i64 = 459;
    /// lsm_set_self_attr
    pub const LSM_SET_SELF_ATTR: i64 = 460;
    /// lsm_list_modules
    pub const LSM_LIST_MODULES: i64 = 461;
    /// mseal
    pub const MSEAL: i64 = 462;
}

/// Canonical name for a syscall number (x86_64), if known.
pub fn syscall_name(nr: i64) -> Option<&'static str> {
    // Generated-style lookup: match on the constant we defined.
    Some(match nr {
        nr::READ => "read",
        nr::WRITE => "write",
        nr::OPEN => "open",
        nr::CLOSE => "close",
        nr::NEWFSTAT => "newfstat",
        nr::MMAP => "mmap",
        nr::MPROTECT => "mprotect",
        nr::MUNMAP => "munmap",
        nr::BRK => "brk",
        nr::RT_SIGACTION => "rt_sigaction",
        nr::RT_SIGPROCMASK => "rt_sigprocmask",
        nr::IOCTL => "ioctl",
        nr::PREAD64 => "pread64",
        nr::PWRITE64 => "pwrite64",
        nr::READV => "readv",
        nr::WRITEV => "writev",
        nr::ACCESS => "access",
        nr::PIPE => "pipe",
        nr::SELECT => "select",
        nr::SCHED_YIELD => "sched_yield",
        nr::MREMAP => "mremap",
        nr::MSYNC => "msync",
        nr::MINCORE => "mincore",
        nr::MADVISE => "madvise",
        nr::SHMGET => "shmget",
        nr::DUP => "dup",
        nr::DUP2 => "dup2",
        nr::NANOSLEEP => "nanosleep",
        nr::GETPID => "getpid",
        nr::SOCKET => "socket",
        nr::CONNECT => "connect",
        nr::ACCEPT => "accept",
        nr::SENDTO => "sendto",
        nr::RECVFROM => "recvfrom",
        nr::BIND => "bind",
        nr::LISTEN => "listen",
        nr::GETSOCKNAME => "getsockname",
        nr::GETPEERNAME => "getpeername",
        nr::SOCKETPAIR => "socketpair",
        nr::SETSOCKOPT => "setsockopt",
        nr::GETSOCKOPT => "getsockopt",
        nr::CLONE => "clone",
        nr::FORK => "fork",
        nr::EXECVE => "execve",
        nr::EXIT => "exit",
        nr::WAIT4 => "wait4",
        nr::KILL => "kill",
        nr::UNAME => "uname",
        nr::FCNTL => "fcntl",
        nr::FLOCK => "flock",
        nr::FSYNC => "fsync",
        nr::FDATASYNC => "fdatasync",
        nr::TRUNCATE => "truncate",
        nr::FTRUNCATE => "ftruncate",
        nr::GETDENTS => "getdents",
        nr::GETCWD => "getcwd",
        nr::CHDIR => "chdir",
        nr::FCHDIR => "fchdir",
        nr::RENAME => "rename",
        nr::MKDIR => "mkdir",
        nr::RMDIR => "rmdir",
        nr::CREAT => "creat",
        nr::LINK => "link",
        nr::UNLINK => "unlink",
        nr::SYMLINK => "symlink",
        nr::READLINK => "readlink",
        nr::CHMOD => "chmod",
        nr::FCHMOD => "fchmod",
        nr::CHOWN => "chown",
        nr::FCHOWN => "fchown",
        nr::UMASK => "umask",
        nr::GETTIMEOFDAY => "gettimeofday",
        nr::GETRLIMIT => "getrlimit",
        nr::GETRUSAGE => "getrusage",
        nr::SYSINFO => "sysinfo",
        nr::TIMES => "times",
        nr::PTRACE => "ptrace",
        nr::GETUID => "getuid",
        nr::SYSLOG => "syslog",
        nr::GETGID => "getgid",
        nr::SETUID => "setuid",
        nr::SETGID => "setgid",
        nr::GETEUID => "geteuid",
        nr::GETEGID => "getegid",
        nr::SETPGID => "setpgid",
        nr::GETPPID => "getppid",
        nr::GETSID => "getsid",
        nr::SIGALTSTACK => "sigaltstack",
        nr::UTIME => "utime",
        nr::MKNOD => "mknod",
        nr::USELIB => "uselib",
        nr::PERSONALITY => "personality",
        nr::USTAT => "ustat",
        nr::STATFS => "statfs",
        nr::FSTATFS => "fstatfs",
        nr::SYSFS => "sysfs",
        nr::GETPRIORITY => "getpriority",
        nr::SETPRIORITY => "setpriority",
        nr::SCHED_SETPARAM => "sched_setparam",
        nr::SCHED_GETPARAM => "sched_getparam",
        nr::SCHED_SETSCHEDULER => "sched_setscheduler",
        nr::SCHED_GETSCHEDULER => "sched_getscheduler",
        nr::SCHED_GET_PRIORITY_MAX => "sched_get_priority_max",
        nr::SCHED_GET_PRIORITY_MIN => "sched_get_priority_min",
        nr::SCHED_RR_GET_INTERVAL => "sched_rr_get_interval",
        nr::MLOCK => "mlock",
        nr::MUNLOCK => "munlock",
        nr::MLOCKALL => "mlockall",
        nr::MUNLOCKALL => "munlockall",
        nr::VHANGUP => "vhangup",
        nr::MODIFY_LDT => "modify_ldt",
        nr::PIVOT_ROOT => "pivot_root",
        nr::_SYSCTL => "_sysctl",
        nr::PRCTL => "prctl",
        nr::ARCH_PRCTL => "arch_prctl",
        nr::ADJTIMEX => "adjtimex",
        nr::SETRLIMIT => "setrlimit",
        nr::CHROOT => "chroot",
        nr::SYNC => "sync",
        nr::ACCT => "acct",
        nr::SETTIMEOFDAY => "settimeofday",
        nr::MOUNT => "mount",
        nr::UMOUNT2 => "umount2",
        nr::SWAPON => "swapon",
        nr::SWAPOFF => "swapoff",
        nr::REBOOT => "reboot",
        nr::SETHOSTNAME => "sethostname",
        nr::SETDOMAINNAME => "setdomainname",
        nr::IOPL => "iopl",
        nr::IOPERM => "ioperm",
        nr::CREATE_MODULE => "create_module",
        nr::INIT_MODULE => "init_module",
        nr::DELETE_MODULE => "delete_module",
        nr::GET_KERNEL_SYMS => "get_kernel_syms",
        nr::QUERY_MODULE => "query_module",
        nr::QUOTACTL => "quotactl",
        nr::NFSSERVCTL => "nfsservctl",
        nr::GETPMSG => "getpmsg",
        nr::PUTPMSG => "putpmsg",
        nr::AFS_SYSCALL => "afs_syscall",
        nr::TUXCALL => "tuxcall",
        nr::SECURITY => "security",
        nr::GETTID => "gettid",
        nr::READAHEAD => "readahead",
        nr::SETXATTR => "setxattr",
        nr::LSETXATTR => "lsetxattr",
        nr::FSETXATTR => "fsetxattr",
        nr::GETXATTR => "getxattr",
        nr::LGETXATTR => "lgetxattr",
        nr::FGETXATTR => "fgetxattr",
        nr::LISTXATTR => "listxattr",
        nr::LLISTXATTR => "llistxattr",
        nr::FLISTXATTR => "flistxattr",
        nr::REMOVEXATTR => "removexattr",
        nr::LREMOVEXATTR => "lremovexattr",
        nr::FREMOVEXATTR => "fremovexattr",
        nr::TKILL => "tkill",
        nr::TIME => "time",
        nr::FUTEX => "futex",
        nr::SCHED_SETAFFINITY => "sched_setaffinity",
        nr::SCHED_GETAFFINITY => "sched_getaffinity",
        nr::SET_THREAD_AREA => "set_thread_area",
        nr::IO_SETUP => "io_setup",
        nr::IO_DESTROY => "io_destroy",
        nr::IO_GETEVENTS => "io_getevents",
        nr::IO_SUBMIT => "io_submit",
        nr::IO_CANCEL => "io_cancel",
        nr::GET_THREAD_AREA => "get_thread_area",
        nr::LOOKUP_DCOOKIE => "lookup_dcookie",
        nr::EPOLL_CREATE => "epoll_create",
        nr::EPOLL_CTL_OLD => "epoll_ctl_old",
        nr::EPOLL_WAIT_OLD => "epoll_wait_old",
        nr::REMAP_FILE_PAGES => "remap_file_pages",
        nr::GETDENTS64 => "getdents64",
        nr::SET_TID_ADDRESS => "set_tid_address",
        nr::RESTART_SYSCALL => "restart_syscall",
        nr::SEMTIMEDOP => "semtimedop",
        nr::FADVISE64 => "fadvise64",
        nr::TIMER_CREATE => "timer_create",
        nr::TIMER_SETTIME => "timer_settime",
        nr::TIMER_GETTIME => "timer_gettime",
        nr::TIMER_GETOVERRUN => "timer_getoverrun",
        nr::TIMER_DELETE => "timer_delete",
        nr::CLOCK_SETTIME => "clock_settime",
        nr::CLOCK_GETTIME => "clock_gettime",
        nr::CLOCK_GETRES => "clock_getres",
        nr::CLOCK_NANOSLEEP => "clock_nanosleep",
        nr::EXIT_GROUP => "exit_group",
        nr::EPOLL_WAIT => "epoll_wait",
        nr::EPOLL_CTL => "epoll_ctl",
        nr::TGKILL => "tgkill",
        nr::UTIMES => "utimes",
        nr::VSERVER => "vserver",
        nr::MBIND => "mbind",
        nr::SET_MEMPOLICY => "set_mempolicy",
        nr::GET_MEMPOLICY => "get_mempolicy",
        nr::MQ_OPEN => "mq_open",
        nr::MQ_UNLINK => "mq_unlink",
        nr::MQ_TIMEDSEND => "mq_timedsend",
        nr::MQ_TIMEDRECEIVE => "mq_timedreceive",
        nr::MQ_NOTIFY => "mq_notify",
        nr::MQ_GETSETATTR => "mq_getsetattr",
        nr::KEXEC_LOAD => "kexec_load",
        nr::WAITID => "waitid",
        nr::ADD_KEY => "add_key",
        nr::REQUEST_KEY => "request_key",
        nr::KEYCTL => "keyctl",
        nr::IOPRIO_SET => "ioprio_set",
        nr::IOPRIO_GET => "ioprio_get",
        nr::INOTIFY_INIT => "inotify_init",
        nr::INOTIFY_ADD_WATCH => "inotify_add_watch",
        nr::INOTIFY_RM_WATCH => "inotify_rm_watch",
        nr::MIGRATE_PAGES => "migrate_pages",
        nr::OPENAT => "openat",
        nr::MKDIRAT => "mkdirat",
        nr::MKNODAT => "mknodat",
        nr::FCHOWNAT => "fchownat",
        nr::FUTIMESAT => "futimesat",
        nr::NEWFSTATAT => "newfstatat",
        nr::UNLINKAT => "unlinkat",
        nr::RENAMEAT => "renameat",
        nr::LINKAT => "linkat",
        nr::SYMLINKAT => "symlinkat",
        nr::READLINKAT => "readlinkat",
        nr::FCHMODAT => "fchmodat",
        nr::FACCESSAT => "faccessat",
        nr::PSELECT6 => "pselect6",
        nr::PPOLL => "ppoll",
        nr::UNSHARE => "unshare",
        nr::SET_ROBUST_LIST => "set_robust_list",
        nr::GET_ROBUST_LIST => "get_robust_list",
        nr::SPLICE => "splice",
        nr::TEE => "tee",
        nr::SYNC_FILE_RANGE => "sync_file_range",
        nr::VMSPLICE => "vmsplice",
        nr::MOVE_PAGES => "move_pages",
        nr::UTIMENSAT => "utimensat",
        nr::EPOLL_PWAIT => "epoll_pwait",
        nr::SIGNALFD => "signalfd",
        nr::TIMERFD_CREATE => "timerfd_create",
        nr::EVENTFD => "eventfd",
        nr::FALLOCATE => "fallocate",
        nr::TIMERFD_SETTIME => "timerfd_settime",
        nr::TIMERFD_GETTIME => "timerfd_gettime",
        nr::ACCEPT4 => "accept4",
        nr::SIGNALFD4 => "signalfd4",
        nr::EVENTFD2 => "eventfd2",
        nr::EPOLL_CREATE1 => "epoll_create1",
        nr::DUP3 => "dup3",
        nr::PIPE2 => "pipe2",
        nr::INOTIFY_INIT1 => "inotify_init1",
        nr::PREADV => "preadv",
        nr::PWRITEV => "pwritev",
        nr::RT_TGSIGQUEUEINFO => "rt_tgsigqueueinfo",
        nr::PERF_EVENT_OPEN => "perf_event_open",
        nr::RECVMMSG => "recvmmsg",
        nr::FANOTIFY_INIT => "fanotify_init",
        nr::FANOTIFY_MARK => "fanotify_mark",
        nr::PRLIMIT64 => "prlimit64",
        nr::NAME_TO_HANDLE_AT => "name_to_handle_at",
        nr::OPEN_BY_HANDLE_AT => "open_by_handle_at",
        nr::CLOCK_ADJTIME => "clock_adjtime",
        nr::SYNCFS => "syncfs",
        nr::SENDMMSG => "sendmmsg",
        nr::SETNS => "setns",
        nr::GETCPU => "getcpu",
        nr::PROCESS_VM_READV => "process_vm_readv",
        nr::PROCESS_VM_WRITEV => "process_vm_writev",
        nr::KCMP => "kcmp",
        nr::FINIT_MODULE => "finit_module",
        nr::SCHED_SETATTR => "sched_setattr",
        nr::SCHED_GETATTR => "sched_getattr",
        nr::RENAMEAT2 => "renameat2",
        nr::SECCOMP => "seccomp",
        nr::GETRANDOM => "getrandom",
        nr::MEMFD_CREATE => "memfd_create",
        nr::KEXEC_FILE_LOAD => "kexec_file_load",
        nr::BPF => "bpf",
        nr::EXECVEAT => "execveat",
        nr::USERFAULTFD => "userfaultfd",
        nr::MEMBARRIER => "membarrier",
        nr::MLOCK2 => "mlock2",
        nr::COPY_FILE_RANGE => "copy_file_range",
        nr::PREADV2 => "preadv2",
        nr::PWRITEV2 => "pwritev2",
        nr::PKEY_MPROTECT => "pkey_mprotect",
        nr::PKEY_ALLOC => "pkey_alloc",
        nr::PKEY_FREE => "pkey_free",
        nr::STATX => "statx",
        nr::IO_PGETEVENTS => "io_pgetevents",
        nr::RSEQ => "rseq",
        nr::PIDFD_SEND_SIGNAL => "pidfd_send_signal",
        nr::IO_URING_SETUP => "io_uring_setup",
        nr::IO_URING_ENTER => "io_uring_enter",
        nr::IO_URING_REGISTER => "io_uring_register",
        nr::OPEN_TREE => "open_tree",
        nr::MOVE_MOUNT => "move_mount",
        nr::FSOPEN => "fsopen",
        nr::FSCONFIG => "fsconfig",
        nr::FSMOUNT => "fsmount",
        nr::FSPICK => "fspick",
        nr::PIDFD_OPEN => "pidfd_open",
        nr::CLONE3 => "clone3",
        nr::CLOSE_RANGE => "close_range",
        nr::OPENAT2 => "openat2",
        nr::PIDFD_GETFD => "pidfd_getfd",
        nr::FACCESSAT2 => "faccessat2",
        nr::PROCESS_MADVISE => "process_madvise",
        nr::EPOLL_PWAIT2 => "epoll_pwait2",
        nr::MOUNT_SETATTR => "mount_setattr",
        nr::QUOTACTL_FD => "quotactl_fd",
        nr::LANDLOCK_CREATE_RULESET => "landlock_create_ruleset",
        nr::LANDLOCK_ADD_RULE => "landlock_add_rule",
        nr::LANDLOCK_RESTRICT_SELF => "landlock_restrict_self",
        nr::MEMFD_SECRET => "memfd_secret",
        nr::PROCESS_MRELEASE => "process_mrelease",
        nr::FUTEX_WAITV => "futex_waitv",
        nr::SET_MEMPOLICY_HOME_NODE => "set_mempolicy_home_node",
        nr::CACHESTAT => "cachestat",
        nr::FCHMODAT2 => "fchmodat2",
        nr::MAP_SHADOW_STACK => "map_shadow_stack",
        nr::FUTEX_WAKE => "futex_wake",
        nr::FUTEX_WAIT => "futex_wait",
        nr::FUTEX_REQUEUE => "futex_requeue",
        nr::STATMOUNT => "statmount",
        nr::LISTMOUNT => "listmount",
        nr::LSM_GET_SELF_ATTR => "lsm_get_self_attr",
        nr::LSM_SET_SELF_ATTR => "lsm_set_self_attr",
        nr::LSM_LIST_MODULES => "lsm_list_modules",
        nr::MSEAL => "mseal",
        _ => return None,
    })
}

impl Dispatcher {
    /// Create an empty dispatcher.
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a handler for `nr`. Errors on duplicates.
    pub fn register(
        &mut self,
        nr: i64,
        name: &'static str,
        mutates: bool,
        handler: Handler,
    ) -> DispatchResult<()> {
        if self.table.contains_key(&nr) {
            return Err(DispatchError::Duplicate(nr));
        }
        self.table.insert(
            nr,
            Entry {
                name,
                handler,
                mutates,
            },
        );
        Ok(())
    }

    /// Register a simple closure handler.
    pub fn register_fn<F>(
        &mut self,
        nr: i64,
        name: &'static str,
        mutates: bool,
        f: F,
    ) -> DispatchResult<()>
    where
        F: Fn(&[i64]) -> SysResult + Send + Sync + 'static,
    {
        self.register(nr, name, mutates, Arc::new(f))
    }

    /// Install an audit hook called once per dispatch (after the
    /// handler runs, with the result).
    pub fn set_audit(&mut self, f: impl Fn(&AuditRecord) + Send + Sync + 'static) {
        self.audit = Some(Arc::new(f));
    }

    /// Dispatch a syscall: route `nr` with `args` (up to 6).
    /// Unregistered numbers return `-ENOSYS` (-38).
    pub fn dispatch(&mut self, nr: i64, args: &[i64]) -> i64 {
        self.dispatches += 1;
        let args_vec: Vec<i64> = args.iter().take(6).copied().collect();
        let (name, result) = match self.table.get(&nr) {
            Some(e) => {
                let r = (e.handler)(&args_vec);
                (e.name.to_string(), r)
            }
            None => {
                self.enosys += 1;
                ("<unregistered>".to_string(), Err(-38))
            }
        };
        let res_i64 = match result {
            Ok(v) => v,
            Err(e) => e,
        };
        if let Some(audit) = &self.audit {
            audit(&AuditRecord {
                nr,
                name,
                args: args_vec,
                result: res_i64,
            });
        }
        res_i64
    }

    /// Number of registered handlers.
    pub fn len(&self) -> usize {
        self.table.len()
    }

    /// Whether the table is empty.
    pub fn is_empty(&self) -> bool {
        self.table.is_empty()
    }

    /// Look up a registered entry's name.
    pub fn name_of(&self, nr: i64) -> Option<&'static str> {
        self.table.get(&nr).map(|e| e.name)
    }

    /// Iterate (nr, name, mutates) for all entries.
    pub fn entries(&self) -> impl Iterator<Item = (i64, &'static str, bool)> + '_ {
        self.table.iter().map(|(&n, e)| (n, e.name, e.mutates))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn register_and_dispatch() {
        let mut d = Dispatcher::new();
        d.register_fn(nr::GETPID, "getpid", false, |_| Ok(1234))
            .unwrap();
        assert_eq!(d.dispatch(nr::GETPID, &[]), 1234);
        assert_eq!(d.dispatches, 1);
    }

    #[test]
    fn args_passed() {
        let mut d = Dispatcher::new();
        d.register_fn(nr::WRITE, "write", true, |a| Ok(a[0] + a[1]))
            .unwrap();
        assert_eq!(d.dispatch(nr::WRITE, &[1, 2, 3]), 3);
    }

    #[test]
    fn enosys_for_unknown() {
        let mut d = Dispatcher::new();
        assert_eq!(d.dispatch(9999, &[]), -38);
        assert_eq!(d.enosys, 1);
    }

    #[test]
    fn duplicate_rejected() {
        let mut d = Dispatcher::new();
        d.register_fn(nr::READ, "read", false, |_| Ok(0)).unwrap();
        assert!(matches!(
            d.register_fn(nr::READ, "read2", false, |_| Ok(0)),
            Err(DispatchError::Duplicate(_))
        ));
    }

    #[test]
    fn audit_fires() {
        let mut d = Dispatcher::new();
        let log = Arc::new(std::sync::Mutex::new(Vec::new()));
        let log2 = log.clone();
        d.set_audit(move |r| log2.lock().unwrap().push((r.nr, r.result)));
        d.register_fn(nr::CLOSE, "close", true, |_| Ok(0)).unwrap();
        d.dispatch(nr::CLOSE, &[7]);
        d.dispatch(31337, &[]);
        let recs = log.lock().unwrap();
        assert_eq!(recs.len(), 2);
        assert_eq!(recs[0], (nr::CLOSE, 0));
        assert_eq!(recs[1], (31337, -38));
    }

    #[test]
    fn errno_passthrough() {
        let mut d = Dispatcher::new();
        d.register_fn(nr::OPEN, "open", false, |_| Err(-2)).unwrap(); // -ENOENT
        assert_eq!(d.dispatch(nr::OPEN, &[0, 0]), -2);
    }

    #[test]
    fn entries_listing() {
        let mut d = Dispatcher::new();
        d.register_fn(nr::READ, "read", false, |_| Ok(0)).unwrap();
        d.register_fn(nr::WRITE, "write", true, |_| Ok(0)).unwrap();
        let v: Vec<_> = d.entries().collect();
        assert_eq!(v.len(), 2);
        assert_eq!(d.name_of(nr::WRITE), Some("write"));
    }

    #[test]
    fn syscall_names() {
        assert_eq!(syscall_name(nr::READ), Some("read"));
        assert_eq!(syscall_name(nr::IO_URING_SETUP), Some("io_uring_setup"));
        assert_eq!(syscall_name(99999), None);
    }
}
