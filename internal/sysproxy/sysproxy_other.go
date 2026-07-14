//go:build !windows && !linux

package sysproxy

import "errors"

var errUnsupported = errors.New("sysproxy: --system-proxy не поддерживается на этой платформе")

func Set(addr string) error { return errUnsupported }

func Unset() error { return nil }
