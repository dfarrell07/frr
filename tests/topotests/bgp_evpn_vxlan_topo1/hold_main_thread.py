#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
"""
hold_main_thread.py PID COMMAND: run COMMAND while zebra's main thread is busy

Only the main thread is stopped, after it has left poll(). The dataplane thread
keeps queueing link events, which the main thread then handles before it reads
its own netlink socket.
"""

import ctypes
import os
import subprocess
import sys
import time

PTRACE_DETACH, PTRACE_SYSCALL = 17, 24
PTRACE_SEIZE, PTRACE_INTERRUPT = 0x4206, 0x4207

libc = ctypes.CDLL(None, use_errno=True)
libc.ptrace.argtypes = [ctypes.c_long] * 4
pid = int(sys.argv[1])


def ptrace(request):
    if libc.ptrace(request, pid, 0, 0) == -1:
        sys.exit("ptrace: " + os.strerror(ctypes.get_errno()))


def stopped_in():
    "Wait for the thread to stop and return the number of its system call"
    os.waitpid(pid, 0)
    with open("/proc/{}/syscall".format(pid)) as syscall:
        return syscall.read().split()[0]


ptrace(PTRACE_SEIZE)
ptrace(PTRACE_INTERRUPT)
poll = stopped_in()

wake = subprocess.Popen(["vtysh", "-d", "zebra", "-c", "show version"])
ptrace(PTRACE_SYSCALL)
while stopped_in() == poll:
    ptrace(PTRACE_SYSCALL)

subprocess.check_call(sys.argv[2], shell=True)
time.sleep(1)
ptrace(PTRACE_DETACH)
wake.wait()
