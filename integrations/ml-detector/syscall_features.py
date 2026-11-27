"""Syscall traces -> feature vectors, shared by training and the live detector.

The feature definition is the one from the thesis (github.com/kumailjanjua001-cmd/Thesis-Project,
extract_features.py): normalised frequency of 95 syscalls plus four behaviour ratios, diversity and
total. Training and live scoring both import this module, so they can't drift apart.

Two parsers:
  "thesis"  reproduces the thesis extractor exactly: the first word on each line counts once.
            Kept for comparison; tests check it rebuilds the thesis dataset.csv.
  "fixed"   (default) understands all three formats the lab meets:
              "    27 mmap"                    uniq -c summary  -> mmap counted 27 times
              "mmap"                           one name per line
              "1234 openat(AT_FDCWD, ...) = 3" live strace -f output
            and ignores strace noise (signals, exits, "<... resumed>" halves of one call).
            The thesis parser counted "27 mmap" as one call; 19 of the 33 training traces use
            that format, so their frequencies were lost.
"""
from __future__ import annotations

import re
from collections import Counter
from pathlib import Path
from typing import Iterable

SYSCALL_COLUMNS = [
    "accept", "access", "arch_prctl", "bind", "brk", "chdir", "chmod",
    "clock_nanosleep", "clone", "close", "close_range", "connect",
    "copy_file_range", "dup2", "epoll_create1", "epoll_ctl", "epoll_pwait",
    "execve", "exit", "exit_group", "faccessat2", "fadvise64", "fchdir", "fchmod",
    "fcntl", "flock", "fork", "fstat", "fsync", "ftruncate", "futex", "getcwd",
    "getdents64", "getegid", "geteuid", "getgid", "getgroups", "getpid", "getppid",
    "getrandom", "getrlimit", "getsockname", "getsockopt", "gettid", "getuid",
    "ioctl", "kill", "listen", "lseek", "madvise", "mkdir", "mmap", "mprotect",
    "munmap", "nanosleep", "newfstatat", "open", "openat", "pipe", "pipe2", "poll",
    "prctl", "pread64", "prlimit64", "read", "readlink", "readlinkat", "recvfrom",
    "rt_sigaction", "rt_sigprocmask", "rt_sigreturn", "select", "sendto",
    "set_robust_list", "set_tid_address", "setsid", "setsockopt", "setuid",
    "sigaltstack", "socket", "splice", "stat", "statfs", "statx", "tgkill",
    "time", "times", "umask", "uname", "unlink", "unlinkat", "vfork", "wait4", "write",
]
BEHAVIOUR_COLUMNS = ["network_ratio", "file_ratio", "memory_ratio", "process_ratio",
                     "syscall_diversity", "total_syscalls"]
ALL_COLUMNS = SYSCALL_COLUMNS + BEHAVIOUR_COLUMNS

NETWORK = {"socket", "connect", "sendto", "recvfrom", "bind", "listen", "accept", "getsockopt", "setsockopt"}
FILE = {"open", "openat", "read", "write", "close", "fstat", "newfstatat", "lseek", "unlink", "unlinkat"}
MEMORY = {"mmap", "mprotect", "brk", "munmap"}
PROCESS = {"fork", "clone", "vfork", "execve", "wait4", "kill", "tgkill"}

_THESIS_WORD = re.compile(r"\b([a-zA-Z_][a-zA-Z0-9_]+)\b")
_COUNTED = re.compile(r"^\s*(\d+)\s+([a-z_][a-z0-9_]*)\s*$")                 # "    27 mmap"
_STRACE_CALL = re.compile(r"^\s*(?:\[pid\s+)?(?:\d+\]?\s+)?([a-z_][a-z0-9_]*)\(")  # "1234 openat(" / "openat("
_NAME_ONLY = re.compile(r"^\s*([a-z_][a-z0-9_]*)\s*$")                      # "mmap"


def parse(lines: Iterable[str], mode: str = "fixed") -> Counter:
    """Count syscalls in a trace. See the module docstring for the two modes."""
    counts: Counter = Counter()
    for line in lines:
        if mode == "thesis":
            m = _THESIS_WORD.search(line)
            if m:
                counts[m.group(1)] += 1
            continue
        if mode != "fixed":
            raise ValueError(f"unknown parser mode {mode!r}")
        if m := _COUNTED.match(line):
            counts[m.group(2)] += int(m.group(1))
        elif m := _STRACE_CALL.match(line):
            counts[m.group(1)] += 1      # "<... x resumed>" lines don't match, so a split call counts once
        elif m := _NAME_ONLY.match(line):
            counts[m.group(1)] += 1
    return counts


def parse_file(path: str | Path, mode: str = "fixed") -> Counter:
    with open(path, "r", errors="ignore") as f:
        return parse(f, mode)


def build_features(counts: Counter) -> dict[str, float]:
    """The thesis feature definition (extract_features.build_features), unchanged."""
    total = sum(counts.values()) if counts else 1
    features = {c: (counts[c] / total if total > 0 else 0.0) for c in SYSCALL_COLUMNS}
    features["network_ratio"] = sum(counts[s] for s in NETWORK) / total
    features["file_ratio"] = sum(counts[s] for s in FILE) / total
    features["memory_ratio"] = sum(counts[s] for s in MEMORY) / total
    features["process_ratio"] = sum(counts[s] for s in PROCESS) / total
    features["total_syscalls"] = total
    features["syscall_diversity"] = len(counts)
    return features


def vector(features: dict[str, float], columns: list[str]) -> list[float]:
    return [float(features[c]) for c in columns]
