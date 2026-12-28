package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/mmini-bot/agentstatus/internal/adapter"
)

func adapterCheckCLI(args []string) int {
	return adapterCheckCLIWithIO(args, os.Stdout, os.Stderr)
}

func adapterCheckCLIWithIO(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("adapter-check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	strict := fs.Bool("strict", false, "also fail when a field is sent faster than the endpoint coalesces (1 s)")
	duration := fs.Duration("duration", 30*time.Second, "how long to run and observe the adapter")
	var rejects repeatFlag
	fs.Var(&rejects, "reject", "answer ok:false with this field path to test rejection handling; repeatable")
	dropAfter := fs.Int("drop-after", 0, "close the socket after N messages to test reconnect and fresh hello")
	jsonOut := fs.Bool("json", false, "print the report as JSON")
	fs.Usage = func() {
		fmt.Fprint(stdout, `Usage: agentstatus adapter-check [flags] -- <adapter command> [args...]

Runs an adapter command against a temporary 0600 Unix socket that acts as a
fake endpoint, validates its messages with the endpoint's own ingestion
validator, and prints PASS/FAIL per check. The temporary socket path is passed
to the adapter in AGENTSTATUS_ADAPTER_SOCKET. Adapter stdout and stderr are
discarded so rejected content or credentials never reach the report or CI
logs. Exit status is 0 only when every check passes.

The -- separator before the command is optional, but must be used when the
command or any of its arguments starts with -.

Flags:
`)
		fs.SetOutput(stdout)
		fs.PrintDefaults()
		fs.SetOutput(stderr)
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	command := fs.Args()
	if len(command) == 0 || command[0] == "" {
		fmt.Fprintf(stderr, "agentstatus adapter-check: an adapter command is required\n\n")
		fs.Usage()
		return 2
	}
	if *duration <= 0 {
		fmt.Fprintf(stderr, "agentstatus adapter-check: --duration must be positive\n")
		return 2
	}
	if *dropAfter < 0 {
		fmt.Fprintf(stderr, "agentstatus adapter-check: --drop-after must not be negative\n")
		return 2
	}
	for _, path := range rejects {
		if strings.TrimSpace(path) == "" {
			fmt.Fprintf(stderr, "agentstatus adapter-check: --reject path must not be empty\n")
			return 2
		}
	}
	report, err := adapter.RunCheck(context.Background(), adapter.CheckConfig{
		Command:   command,
		Duration:  *duration,
		Strict:    *strict,
		Reject:    append([]string(nil), rejects...),
		DropAfter: *dropAfter,
	})
	if err != nil {
		fmt.Fprintf(stderr, "agentstatus adapter-check: %v\n", err)
		return 1
	}
	if *jsonOut {
		data, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			fmt.Fprintf(stderr, "agentstatus adapter-check: encoding report: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "%s\n", data)
	} else {
		passed := 0
		for _, check := range report.Checks {
			if check.Pass {
				passed++
				fmt.Fprintf(stdout, "PASS %s\n", check.Name)
			} else {
				fmt.Fprintf(stdout, "FAIL %s: %s\n", check.Name, check.Detail)
			}
		}
		status := "FAIL"
		if report.Pass {
			status = "PASS"
		}
		fmt.Fprintf(stdout, "adapter-check: %s (%d/%d checks)\n", status, passed, len(report.Checks))
	}
	if !report.Pass {
		return 1
	}
	return 0
}
