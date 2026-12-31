package hermes

import (
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/mmini-bot/agentstatus/internal/adapter"
)

// childProcess tracks the harness child launched by the sidecar using the
// generic wrapper's process-group, start-time and exit-status helpers.
type childProcess struct {
	cmd        *exec.Cmd
	pid        int
	startToken string
	startedAt  time.Time
	stdoutR    *os.File
	stderrR    *os.File
	waitCh     chan error
	drainWG    sync.WaitGroup
}

func setEnvValue(env []string, key, value string) []string {
	prefix := key + "="
	out := make([]string, 0, len(env)+1)
	replaced := false
	for _, kv := range env {
		if strings.HasPrefix(kv, prefix) {
			if !replaced {
				out = append(out, prefix+value)
				replaced = true
			}
			continue
		}
		out = append(out, kv)
	}
	if !replaced {
		out = append(out, prefix+value)
	}
	return out
}

func startChild(cfg *Config, eventPath string, tokenFile string, activity *activityTracker, startedAt time.Time, log *slog.Logger) (*childProcess, error) {
	var stdin io.Reader = cfg.Stdin
	var devNull *os.File
	if stdin == nil {
		f, err := os.Open(os.DevNull)
		if err != nil {
			return nil, fmt.Errorf("hermes: opening %s: %w", os.DevNull, err)
		}
		devNull = f
		stdin = f
	}
	stdoutR, stdoutW, err := os.Pipe()
	if err != nil {
		if devNull != nil {
			_ = devNull.Close()
		}
		return nil, fmt.Errorf("hermes: stdout pipe: %w", err)
	}
	stderrR, stderrW, err := os.Pipe()
	if err != nil {
		_ = stdoutR.Close()
		_ = stdoutW.Close()
		if devNull != nil {
			_ = devNull.Close()
		}
		return nil, fmt.Errorf("hermes: stderr pipe: %w", err)
	}
	cmd := exec.Command(cfg.Command[0], cfg.Command[1:]...)
	cmd.Stdin = stdin
	cmd.Stdout = stdoutW
	cmd.Stderr = stderrW
	cmd.SysProcAttr = adapter.ProcessGroupAttr()
	cmd.Env = setEnvValue(os.Environ(), EnvEventsSocket, eventPath)
	if tokenFile != "" {
		cmd.Env = setEnvValue(cmd.Env, EnvEventsTokenFile, tokenFile)
	}
	if err := cmd.Start(); err != nil {
		_ = stdoutR.Close()
		_ = stdoutW.Close()
		_ = stderrR.Close()
		_ = stderrW.Close()
		if devNull != nil {
			_ = devNull.Close()
		}
		return nil, fmt.Errorf("hermes: starting %q: %w", cfg.Command[0], err)
	}
	_ = stdoutW.Close()
	_ = stderrW.Close()
	if devNull != nil {
		_ = devNull.Close()
	}
	child := &childProcess{
		cmd:       cmd,
		pid:       cmd.Process.Pid,
		startedAt: startedAt,
		stdoutR:   stdoutR,
		stderrR:   stderrR,
		waitCh:    make(chan error, 1),
	}
	start, err := adapter.ProcessStartTime(child.pid)
	if err != nil {
		log.Warn("process identity could not be verified; availability will remain unknown",
			"pid", child.pid, "error", err)
		start = ""
	}
	child.startToken = start
	child.drainWG.Add(2)
	go drainChildPipe(stdoutR, cfg.Stdout, activity, &child.drainWG)
	go drainChildPipe(stderrR, cfg.Stderr, activity, &child.drainWG)
	go func() {
		child.waitCh <- cmd.Wait()
	}()
	return child, nil
}

func drainChildPipe(r *os.File, w io.Writer, activity *activityTracker, wg *sync.WaitGroup) {
	defer wg.Done()
	defer r.Close()
	if w == nil {
		w = io.Discard
	}
	buf := make([]byte, 32*1024)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			activity.recordOutput(n, time.Now())
			if _, werr := w.Write(buf[:n]); werr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}
