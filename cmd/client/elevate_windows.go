//go:build windows

package main

import (
	"fmt"
	"os"
	"strings"

	"golang.org/x/sys/windows"
)

func ensureElevated() {
	if windows.GetCurrentProcessToken().IsElevated() {
		return
	}

	exe, err := os.Executable()
	if err != nil {
		fmt.Fprintln(os.Stderr, "icmp-client: не удалось определить путь к exe:", err)
		os.Exit(1)
	}
	cwd, _ := os.Getwd()
	args := strings.Join(os.Args[1:], " ")

	verbPtr, _ := windows.UTF16PtrFromString("runas")
	exePtr, _ := windows.UTF16PtrFromString(exe)
	argsPtr, _ := windows.UTF16PtrFromString(args)
	cwdPtr, _ := windows.UTF16PtrFromString(cwd)

	if err := windows.ShellExecute(0, verbPtr, exePtr, argsPtr, cwdPtr, windows.SW_NORMAL); err != nil {
		fmt.Fprintln(os.Stderr,
			"icmp-client: нужны права администратора для raw ICMP-сокета (UAC отклонён?):", err)
		os.Exit(1)
	}
	os.Exit(0)
}
