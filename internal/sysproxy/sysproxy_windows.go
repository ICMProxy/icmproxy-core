//go:build windows

package sysproxy

import (
	"log/slog"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const regPath = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`

const (
	internetOptionSettingsChanged = 39
	internetOptionRefresh         = 37
)

var (
	wininet               = windows.NewLazySystemDLL("wininet.dll")
	procInternetSetOption = wininet.NewProc("InternetSetOptionW")
)

var saved struct {
	enable    uint32
	server    string
	hadServer bool
	captured  bool
}

func Set(addr string) error {
	k, err := registry.OpenKey(registry.CURRENT_USER, regPath, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()

	if !saved.captured {
		if v, _, err := k.GetIntegerValue("ProxyEnable"); err == nil {
			saved.enable = uint32(v)
		}
		if s, _, err := k.GetStringValue("ProxyServer"); err == nil {
			saved.server = s
			saved.hadServer = true
		}
		saved.captured = true
	}

	if err := k.SetDWordValue("ProxyEnable", 1); err != nil {
		return err
	}
	if err := k.SetStringValue("ProxyServer", addr); err != nil {
		return err
	}
	refresh()
	slog.Info("system proxy enabled (Windows)", "proxy", addr)
	return nil
}

func Unset() error {
	if !saved.captured {
		return nil
	}
	k, err := registry.OpenKey(registry.CURRENT_USER, regPath, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()

	if err := k.SetDWordValue("ProxyEnable", saved.enable); err != nil {
		return err
	}
	if saved.hadServer {
		_ = k.SetStringValue("ProxyServer", saved.server)
	} else {
		_ = k.DeleteValue("ProxyServer")
	}
	refresh()
	slog.Info("system proxy restored (Windows)")
	return nil
}

func refresh() {
	_, _, _ = procInternetSetOption.Call(0, internetOptionSettingsChanged, 0, 0)
	_, _, _ = procInternetSetOption.Call(0, internetOptionRefresh, 0, 0)
}
