//go:build windows

// lateinject attaches to an already running process and loads a DLL into it.
// usage: lateinject.exe --spawn-suspended <exe>
//
//	lateinject.exe <process.exe> <dll> [timeout-seconds] [since-unix-ms]
//
// With since-unix-ms only processes created at or after that time are considered,
// so an older instance of the same exe is never picked.
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
	"unsafe"
)

const (
	processAllAccess = 0x1F0FFF
	memCommit        = 0x1000
	memReserve       = 0x2000
	pageReadWrite    = 0x04
	th32csSnapProc   = 0x2
	infinite         = 0xFFFFFFFF
)

var (
	kernel32           = syscall.NewLazyDLL("kernel32.dll")
	openProcess        = kernel32.NewProc("OpenProcess")
	virtualAllocEx     = kernel32.NewProc("VirtualAllocEx")
	writeProcessMemory = kernel32.NewProc("WriteProcessMemory")
	createRemoteThread = kernel32.NewProc("CreateRemoteThread")
	waitForSingleObj   = kernel32.NewProc("WaitForSingleObject")
	getExitCodeThread  = kernel32.NewProc("GetExitCodeThread")
)

func createdAt(pid uint32) time.Time {
	h, err := syscall.OpenProcess(0x1000, false, pid) // PROCESS_QUERY_LIMITED_INFORMATION
	if err != nil {
		return time.Time{}
	}
	defer syscall.CloseHandle(h)
	var c, e, k, u syscall.Filetime
	if syscall.GetProcessTimes(h, &c, &e, &k, &u) != nil {
		return time.Time{}
	}
	return time.Unix(0, c.Nanoseconds())
}

func findPID(name string, since time.Time) uint32 {
	snap, err := syscall.CreateToolhelp32Snapshot(th32csSnapProc, 0)
	if err != nil {
		return 0
	}
	defer syscall.CloseHandle(snap)
	var pe syscall.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	if syscall.Process32First(snap, &pe) != nil {
		return 0
	}
	for {
		if syscall.UTF16ToString(pe.ExeFile[:]) == name && !createdAt(pe.ProcessID).Before(since) {
			return pe.ProcessID
		}
		if syscall.Process32Next(snap, &pe) != nil {
			return 0
		}
	}
}

func inject(pid uint32, dll string) error {
	h, _, err := openProcess.Call(processAllAccess, 0, uintptr(pid))
	if h == 0 {
		return fmt.Errorf("OpenProcess: %v", err)
	}
	defer syscall.CloseHandle(syscall.Handle(h))

	path, _ := syscall.UTF16FromString(dll)
	size := uintptr(len(path) * 2)
	mem, _, err := virtualAllocEx.Call(h, 0, size, memCommit|memReserve, pageReadWrite)
	if mem == 0 {
		return fmt.Errorf("VirtualAllocEx: %v", err)
	}
	if r, _, err := writeProcessMemory.Call(h, mem, uintptr(unsafe.Pointer(&path[0])), size, 0); r == 0 {
		return fmt.Errorf("WriteProcessMemory: %v", err)
	}
	// kernel32 sits at the same base in every process of a wine session
	loadLib := kernel32.NewProc("LoadLibraryW").Addr()
	th, _, err := createRemoteThread.Call(h, 0, 0, loadLib, mem, 0, 0)
	if th == 0 {
		return fmt.Errorf("CreateRemoteThread: %v", err)
	}
	defer syscall.CloseHandle(syscall.Handle(th))
	waitForSingleObj.Call(th, 15000)
	var code uint32
	getExitCodeThread.Call(th, uintptr(unsafe.Pointer(&code)))
	if code == 0 {
		return fmt.Errorf("LoadLibraryW returned NULL")
	}
	return nil
}

// spawnSuspended creates exe with CREATE_SUSPENDED and stays alive as its parent.
func spawnSuspended(exe string, extra []string) {
	line := `"` + exe + `"`
	for _, a := range extra {
		line += " " + a
	}
	cmdline, _ := syscall.UTF16PtrFromString(line)
	dir, _ := syscall.UTF16PtrFromString(filepath.Dir(exe))
	var si syscall.StartupInfo
	si.Cb = uint32(unsafe.Sizeof(si))
	var pi syscall.ProcessInformation
	if err := syscall.CreateProcess(nil, cmdline, nil, nil, false, 0x4, nil, dir, &si, &pi); err != nil {
		fmt.Fprintln(os.Stderr, "spawn failed:", err)
		os.Exit(1)
	}
	fmt.Printf("spawned suspended %s pid %d\n", exe, pi.ProcessId)
	waitForSingleObj.Call(uintptr(pi.Process), infinite) // the child is never resumed
}

func main() {
	if len(os.Args) >= 3 && os.Args[1] == "--spawn-suspended" {
		spawnSuspended(os.Args[2], os.Args[3:])
		return
	}
	if len(os.Args) < 3 {
		fmt.Fprintln(os.Stderr, "usage: lateinject.exe <process.exe> <dll> [timeout-seconds]")
		os.Exit(2)
	}
	timeout := 60
	if len(os.Args) > 3 {
		timeout, _ = strconv.Atoi(os.Args[3])
	}
	var since time.Time
	if len(os.Args) > 4 {
		ms, _ := strconv.ParseInt(os.Args[4], 10, 64)
		since = time.UnixMilli(ms)
	}
	deadline := time.Now().Add(time.Duration(timeout) * time.Second)
	var pid uint32
	for pid == 0 {
		if pid = findPID(os.Args[1], since); pid != 0 {
			break
		}
		if time.Now().After(deadline) {
			fmt.Fprintln(os.Stderr, "process not found:", os.Args[1])
			os.Exit(1)
		}
		time.Sleep(250 * time.Millisecond)
	}
	if err := inject(pid, os.Args[2]); err != nil {
		fmt.Fprintln(os.Stderr, "inject failed:", err)
		os.Exit(1)
	}
	fmt.Printf("injected %s into pid %d\n", os.Args[2], pid)
}
