// SPDX-License-Identifier: GPL-3.0-or-later

//go:build unix

package bench

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
)

// quitSignal makes the nginx master shut down gracefully
// (https://nginx.org/en/docs/control.html).
const quitSignal = syscall.SIGQUIT

func alive(pid int) bool { return syscall.Kill(pid, 0) == nil }

// maxRSS returns ru_maxrss in bytes: Linux and the BSDs report kilobytes,
// macOS bytes (getrusage(2) of each).
func maxRSS(who int) int64 {
	var ru syscall.Rusage
	if err := syscall.Getrusage(who, &ru); err != nil {
		return 0
	}
	n := ru.Maxrss
	if runtime.GOOS != "darwin" {
		n *= 1024
	}
	return n
}

func selfPeakRSS() int64     { return maxRSS(syscall.RUSAGE_SELF) }
func childrenPeakRSS() int64 { return maxRSS(syscall.RUSAGE_CHILDREN) }

// nginxMemory returns the resident sizes of the master and of its
// children, read from /proc (proc(5)); without /proc it returns zeros.
func nginxMemory(master int) Memory {
	var m Memory
	var pss bool
	m.NginxMaster, pss = procRSS(master)
	m.RSS = !pss
	if m.NginxMaster == 0 {
		return Memory{}
	}
	dirs, err := filepath.Glob("/proc/[0-9]*")
	if err != nil {
		return m
	}
	for _, d := range dirs {
		pid, err := strconv.Atoi(filepath.Base(d))
		if err != nil || procParent(pid) != master {
			continue
		}
		m.Workers++
		n, pss := procRSS(pid)
		m.NginxWorkers += n
		m.RSS = m.RSS || !pss
	}
	return m
}

// procRSS returns the proportional set size of a process (Pss in
// /proc/PID/smaps_rollup, Linux 4.14+) and true: pages shared by the
// master and its workers count once in all, split among them, so the
// sizes of the processes add up. When smaps_rollup cannot be read (a
// worker is not dumpable, and root needs CAP_SYS_PTRACE to read it) it
// returns VmRSS from /proc/PID/status, which counts shared pages in every
// process, and false.
func procRSS(pid int) (int64, bool) {
	if n := procField(pid, "smaps_rollup", "Pss:"); n > 0 {
		return n, true
	}
	return procField(pid, "status", "VmRSS:"), false
}

// procField reads a "Name: N kB" line of a /proc file.
func procField(pid int, file, name string) int64 {
	data, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), file)) //nolint:gosec // a /proc file of a pid this run found
	if err != nil {
		return 0
	}
	for line := range bytes.Lines(data) {
		rest, ok := bytes.CutPrefix(line, []byte(name))
		if !ok {
			continue
		}
		f := strings.Fields(string(rest))
		if len(f) == 2 && f[1] == "kB" {
			if n, err := strconv.ParseInt(f[0], 10, 64); err == nil {
				return n * 1024
			}
		}
	}
	return 0
}

// procParent reads the parent PID from /proc/PID/stat; the command name
// in parentheses may contain spaces, so the fields after the last ')'
// are used.
func procParent(pid int) int {
	data, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "stat"))
	if err != nil {
		return 0
	}
	i := bytes.LastIndexByte(data, ')')
	if i < 0 {
		return 0
	}
	f := strings.Fields(string(data[i+1:]))
	if len(f) < 2 {
		return 0
	}
	ppid, _ := strconv.Atoi(f[1])
	return ppid
}

// memAvailable returns MemAvailable from /proc/meminfo, or 0.
func memAvailable() int64 {
	data, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0
	}
	for line := range bytes.Lines(data) {
		if rest, ok := bytes.CutPrefix(line, []byte("MemAvailable:")); ok {
			f := strings.Fields(string(rest))
			if len(f) == 2 && f[1] == "kB" {
				if n, err := strconv.ParseInt(f[0], 10, 64); err == nil {
					return n * 1024
				}
			}
		}
	}
	return 0
}

// hasProc reports whether /proc is a Linux procfs.
func hasProc() bool {
	_, err := os.Stat("/proc/self/stat")
	return err == nil
}

// procComm returns /proc/PID/comm without its newline, or "".
func procComm(pid int) string {
	data, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "comm"))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}
