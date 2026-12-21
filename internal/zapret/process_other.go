//go:build !linux

package zapret

import "os/exec"

func setGracefulCancel(*exec.Cmd) {}

func killStray(string, string) {}
