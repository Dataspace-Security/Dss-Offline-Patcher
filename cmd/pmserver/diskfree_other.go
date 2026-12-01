//go:build !linux && !darwin

package main

import "errors"

func diskFree(string) (int64, error) {
	return 0, errors.New("not supported on this platform")
}
