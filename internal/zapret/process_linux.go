//go:build linux

package zapret

import (
	"bytes"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func setGracefulCancel(command *exec.Cmd) {
	command.WaitDelay = 3 * time.Second
	command.Cancel = func() error {
		if command.Process == nil {
			return nil
		}
		return command.Process.Signal(syscall.SIGTERM)
	}
}

// killStray ends instances of binary left on the queue argument by a daemon
// that died before it could stop them (SIGKILL, a crash): the orphan keeps
// the queue, and the next nfqws2 fails with "nfq_create_queue(): Operation
// not permitted". Pdeathsig cannot do this: nfqws2 drops privileges, which
// clears it.
func killStray(binary, queueArgument string) {
	wantNum := strings.TrimPrefix(queueArgument, "--qnum=")
	cleanBinary := filepath.Clean(binary)
	processes, _ := filepath.Glob("/proc/[0-9]*/cmdline")
	for _, cmdlinePath := range processes {
		procDir := filepath.Dir(cmdlinePath)
		exe, _ := os.Readlink(filepath.Join(procDir, "exe"))
		data, err := os.ReadFile(cmdlinePath)
		if err != nil {
			continue
		}
		fields := bytes.Split(bytes.TrimRight(data, "\x00"), []byte{0})
		if len(fields) == 0 {
			continue
		}
		arg0 := filepath.Clean(string(fields[0]))
		if arg0 != cleanBinary && filepath.Clean(exe) != cleanBinary {
			continue
		}
		matched := false
		for i := 1; i < len(fields); i++ {
			f := string(fields[i])
			if f == queueArgument || (f == "--qnum" && i+1 < len(fields) && string(fields[i+1]) == wantNum) {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		pid, err := strconv.Atoi(filepath.Base(procDir))
		if err != nil || pid == os.Getpid() {
			continue
		}
		log.Printf("zapret: stopping nfqws2 %d left by a previous run", pid)
		_ = syscall.Kill(pid, syscall.SIGTERM)
		alive := true
		for i := 0; i < 10; i++ {
			if err := syscall.Kill(pid, 0); err != nil {
				alive = false
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		if alive {
			_ = syscall.Kill(pid, syscall.SIGKILL)
			time.Sleep(50 * time.Millisecond)
		}
	}
}
