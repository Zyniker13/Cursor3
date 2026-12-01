// Package cli is the fingerprint command line.
package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/Zyniker13/Cursor3/internal/collect"
	"github.com/Zyniker13/Cursor3/internal/diff"
	"github.com/Zyniker13/Cursor3/internal/report"
)

// Version is the fingerprint command version.
const Version = "1.0.0"

const usageText = `fingerprint — stable environment report for laptop vs CI vs container diffs

The project under test does not need a new package manager. Run this command
in each environment and diff the reports.

Usage:
  fingerprint [flags]
  fingerprint diff [flags] <left.json> <right.json>
  fingerprint --help
  fingerprint --version

Flags:
  --json              Write canonical JSON instead of the text report
  --out <file>        Write the report or diff to a file instead of stdout
  --section <names>   Comma-separated section filter
                      (toolchain, environment, locale, certificates, dns, host, volatile)
  --probe             Add a volatile DNS lookup of example.com (diff ignores it by default)

Diff flags:
  --include-volatile  Compare hostname, capture time, and DNS probe
  --json              Write the diff as canonical JSON
  --out <file>        Write the diff to a file
  --section <names>   Limit compared sections. Naming volatile compares it.

Exit codes:
  0  success, including a diff that found differences
  2  usage error, unreadable input, or invalid report
`

// Run executes the CLI and returns the process exit code.
func Run(args []string, stdout, stderr io.Writer) int {
	return RunWith(args, stdout, stderr, nil)
}

// RunWith is Run with an optional collected input. Tests pass a fixture input.
// A nil input reads the live machine.
func RunWith(args []string, stdout, stderr io.Writer, override *collect.Input) int {
	if len(args) == 0 {
		return runCollect(nil, stdout, stderr, override)
	}
	switch args[0] {
	case "diff":
		return runDiff(args[1:], stdout, stderr)
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usageText)
		return 0
	case "version", "--version", "-version":
		fmt.Fprintf(stdout, "fingerprint %s\n", Version)
		return 0
	default:
		if strings.HasPrefix(args[0], "-") {
			return runCollect(args, stdout, stderr, override)
		}
		fmt.Fprintf(stderr, "unknown command %q\n\n%s", args[0], usageText)
		return 2
	}
}

func runCollect(args []string, stdout, stderr io.Writer, override *collect.Input) int {
	fs := flag.NewFlagSet("fingerprint", flag.ContinueOnError)
	fs.SetOutput(stderr)
	jsonOut := fs.Bool("json", false, "canonical JSON")
	outPath := fs.String("out", "", "write to file")
	probe := fs.Bool("probe", false, "volatile DNS probe")
	help := fs.Bool("help", false, "help")
	version := fs.Bool("version", false, "version")
	var sections multiFlag
	fs.Var(&sections, "section", "section filter")
	fs.Usage = func() { fmt.Fprint(stderr, usageText) }
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *help {
		fmt.Fprint(stdout, usageText)
		return 0
	}
	if *version {
		fmt.Fprintf(stdout, "fingerprint %s\n", Version)
		return 0
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "unexpected argument %q\n\n%s", fs.Arg(0), usageText)
		return 2
	}
	selected, err := report.ParseSections(sections)
	if err != nil {
		fmt.Fprintf(stderr, "%s\n", err.Error())
		return 2
	}
	var in collect.Input
	if override != nil {
		in = *override
	} else {
		in = collect.LiveInput()
	}
	if *probe {
		in.Probe = true
	}
	rep := collect.Collect(in)
	var data []byte
	if *jsonOut {
		data, err = rep.JSON(selected)
	} else {
		data = []byte(rep.Text(selected))
		err = nil
	}
	if err != nil {
		fmt.Fprintf(stderr, "encode report: %s\n", err.Error())
		return 2
	}
	return writeOut(*outPath, data, stdout, stderr)
}

func runDiff(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("fingerprint diff", flag.ContinueOnError)
	fs.SetOutput(stderr)
	jsonOut := fs.Bool("json", false, "canonical JSON")
	outPath := fs.String("out", "", "write to file")
	includeVolatile := fs.Bool("include-volatile", false, "compare volatile fields")
	help := fs.Bool("help", false, "help")
	var sections multiFlag
	fs.Var(&sections, "section", "section filter")
	fs.Usage = func() { fmt.Fprint(stderr, usageText) }
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *help {
		fmt.Fprint(stdout, usageText)
		return 0
	}
	if fs.NArg() != 2 {
		fmt.Fprintf(stderr, "fingerprint diff requires two JSON report files\n\n%s", usageText)
		return 2
	}
	selected, err := report.ParseSections(sections)
	if err != nil {
		fmt.Fprintf(stderr, "%s\n", err.Error())
		return 2
	}
	left, err := diff.Load(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(stderr, "left report: %s\n", err.Error())
		return 2
	}
	right, err := diff.Load(fs.Arg(1))
	if err != nil {
		fmt.Fprintf(stderr, "right report: %s\n", err.Error())
		return 2
	}
	result := diff.Compare(left, right, diff.Options{
		IncludeVolatile: *includeVolatile,
		Sections:        selected,
	})
	var data []byte
	if *jsonOut {
		data, err = result.JSON()
		if err != nil {
			fmt.Fprintf(stderr, "encode diff: %s\n", err.Error())
			return 2
		}
	} else {
		data = []byte(result.Text())
	}
	return writeOut(*outPath, data, stdout, stderr)
}

func writeOut(path string, data []byte, stdout, stderr io.Writer) int {
	if path == "" {
		if _, err := stdout.Write(data); err != nil {
			fmt.Fprintf(stderr, "write stdout: %s\n", err.Error())
			return 2
		}
		return 0
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		fmt.Fprintf(stderr, "write %s: %s\n", path, err.Error())
		return 2
	}
	return 0
}

type multiFlag []string

func (m *multiFlag) String() string { return strings.Join(*m, ",") }

func (m *multiFlag) Set(v string) error {
	*m = append(*m, v)
	return nil
}
