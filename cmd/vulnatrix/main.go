// Command vulnatrix validates the findings, builds the canonical dataset and
// exports it to the formats of other tools.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/synt0x-lab/vulnatrix/internal/catalog"
	"github.com/synt0x-lab/vulnatrix/internal/export"
	"github.com/synt0x-lab/vulnatrix/internal/finding"
	"github.com/synt0x-lab/vulnatrix/internal/links"
	"github.com/synt0x-lab/vulnatrix/internal/severity"
	"github.com/synt0x-lab/vulnatrix/schema"
)

const usage = `usage:
  vulnatrix validate [--findings dir] [--previous file]
  vulnatrix build    [--findings dir] [--out file] [--dataset-version x.y.z] [--release]
  vulnatrix export   --format name [--in file] [--out file]
                     [--severity-file file] [--severity-default level]
                     [--include-typical-cvss]
  vulnatrix new      [--findings dir] CLASS
  vulnatrix approve  [--findings dir] ID     (the maintainer, in a terminal)
  vulnatrix links    [--findings dir]        (uses the network)
  vulnatrix version

formats: %s
%s need a severity for every finding. In a terminal, export asks for the
missing ones and saves the answers to severity.yaml. With --severity-file or
--severity-default it never asks; a finding without a severity is an error.

--include-typical-cvss (pwndoc, sysreptor) fills the CVSS field with the typical
vector of a finding. It is not a rating: review it for every finding.

--previous is vulnatrix.json of the last release; validate fails if one of its
findings is gone.

links asks whether the references of the findings still answer. It is the only
command that uses the network. It fails if a page is gone or cannot be reached;
pages that moved or refuse automated requests are only listed.
`

// version is set by the release build (tools/release-assets.sh). Without it,
// currentVersion takes the module version, which "go install ...@latest" records.
var version string

func currentVersion() string {
	module := ""
	if info, ok := debug.ReadBuildInfo(); ok {
		module = info.Main.Version
	}
	return resolveVersion(version, module)
}

func resolveVersion(release, module string) string {
	switch {
	case release != "":
		return release
	case module == "" || module == "(devel)":
		return "0.0.0-dev"
	}
	return strings.TrimPrefix(module, "v")
}

var errUsage = errors.New("wrong arguments")

// env is what a command sees of the process, replaceable in tests.
type env struct {
	in          io.Reader
	out, err    io.Writer
	interactive bool // stdin and stderr are a terminal
	now         func() time.Time
}

func main() {
	e := env{
		in: os.Stdin, out: os.Stdout, err: os.Stderr, now: time.Now,
		interactive: term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stderr.Fd())), //nolint:gosec // G115: a descriptor fits
	}
	if err := run(e, os.Args[1:]); err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, "vulnatrix:", err)
		if errors.Is(err, errUsage) {
			printUsage(os.Stderr)
		}
		os.Exit(1)
	}
}

func printUsage(w io.Writer) {
	var need []string
	for _, n := range export.Names() {
		if export.Formats[n].NeedsSeverity {
			need = append(need, n)
		}
	}
	_, _ = fmt.Fprintf(w, usage, strings.Join(export.Names(), ", "), strings.Join(need, " and "))
}

func run(e env, args []string) error {
	if len(args) == 0 {
		return errUsage
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	fs.SetOutput(e.err)
	fs.Usage = func() { printUsage(e.err) }
	switch args[0] {
	case "validate":
		return validate(e, fs, args[1:])
	case "build":
		return build(e, fs, args[1:])
	case "export":
		return runExport(e, fs, args[1:])
	case "new":
		return newFinding(e, fs, args[1:])
	case "approve":
		return approve(e, fs, args[1:])
	case "links":
		return checkLinks(e, fs, args[1:])
	case "version", "--version":
		_, err := fmt.Fprintf(e.out, "vulnatrix %s (schema %s, CWE %s)\n", currentVersion(), finding.SchemaVersion, catalog.CWEVersion())
		return err
	case "help", "-h", "--help":
		printUsage(e.out)
		return nil
	}
	return errUsage
}

func parse(fs *flag.FlagSet, args []string, positional int) error {
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != positional {
		return errUsage
	}
	return nil
}

func validate(e env, fs *flag.FlagSet, args []string) error {
	dir := fs.String("findings", "findings", "")
	previous := fs.String("previous", "", "")
	if err := parse(fs, args, 0); err != nil {
		return err
	}
	findings, err := finding.LoadDir(*dir)
	if err != nil {
		return err
	}
	if *previous != "" {
		data, err := os.ReadFile(*previous) //nolint:gosec // G703: the user names the file
		if err != nil {
			return err
		}
		if err := finding.CheckPrevious(data, findings); err != nil {
			return fmt.Errorf("%s: %w", *previous, err)
		}
	}
	for _, w := range finding.Warnings(findings) {
		if _, err := fmt.Fprintln(e.err, "warning:", w); err != nil {
			return err
		}
	}
	drafts := finding.Dataset{Findings: findings}.Drafts()
	_, err = fmt.Fprintf(e.out, "%d findings valid, %d of them drafts\n", len(findings), len(drafts))
	return err
}

func build(e env, fs *flag.FlagSet, args []string) error {
	dir := fs.String("findings", "findings", "")
	out := fs.String("out", filepath.Join("dist", "vulnatrix.json"), "")
	version := fs.String("dataset-version", "0.0.0-dev", "")
	release := fs.Bool("release", false, "")
	if err := parse(fs, args, 0); err != nil {
		return err
	}
	when, err := buildTime(e.now())
	if err != nil {
		return err
	}
	findings, err := finding.LoadDir(*dir)
	if err != nil {
		return err
	}
	d := finding.Dataset{
		SchemaVersion: finding.SchemaVersion, DatasetVersion: *version,
		GeneratedAt: when.UTC().Format(time.RFC3339), CWEVersion: catalog.CWEVersion(), Findings: findings,
	}
	if drafts := d.Drafts(); *release && len(drafts) > 0 {
		return fmt.Errorf("a release holds approved findings only, not approved: %s", strings.Join(drafts, ", "))
	}
	data, err := finding.Encode(d)
	if err != nil {
		return err
	}
	// The result must satisfy the published schema, for example its version.
	if _, err := finding.Decode(data); err != nil {
		return err
	}
	if err := write(e, *out, data, fmt.Sprintf("%d findings", len(findings))); err != nil {
		return err
	}
	// A dataset always travels with the schema it was checked against.
	return write(e, filepath.Join(filepath.Dir(*out), "vulnatrix.schema.json"), schema.JSON, "schema "+finding.SchemaVersion)
}

// buildTime is SOURCE_DATE_EPOCH if set, so that a release can be rebuilt.
func buildTime(now time.Time) (time.Time, error) {
	s := os.Getenv("SOURCE_DATE_EPOCH")
	if s == "" {
		return now, nil
	}
	sec, err := strconv.ParseInt(s, 10, 64)
	if err != nil || sec < 0 || sec > now.Unix() {
		return time.Time{}, fmt.Errorf("SOURCE_DATE_EPOCH %q is not a past time", s)
	}
	return time.Unix(sec, 0), nil
}

func runExport(e env, fs *flag.FlagSet, args []string) error {
	name := fs.String("format", "", "")
	in := fs.String("in", filepath.Join("dist", "vulnatrix.json"), "")
	out := fs.String("out", "", "")
	file := fs.String("severity-file", "", "")
	def := fs.String("severity-default", "", "")
	cvss := fs.Bool("include-typical-cvss", false, "")
	if err := parse(fs, args, 0); err != nil {
		return err
	}
	given := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { given[f.Name] = true })
	format, ok := export.Formats[*name]
	if !ok {
		return fmt.Errorf("%w: unknown format %q", errUsage, *name)
	}
	if !format.NeedsSeverity && (given["severity-file"] || given["severity-default"]) {
		return fmt.Errorf("%w: %s has no severity", errUsage, *name)
	}
	if *cvss && format.NoTypicalCVSS != "" {
		return fmt.Errorf("--include-typical-cvss with %s: %s", *name, format.NoTypicalCVSS)
	}
	data, err := os.ReadFile(*in) //nolint:gosec // G703: the user names the file
	if err != nil {
		return err
	}
	d, err := finding.Decode(data)
	if err != nil {
		return fmt.Errorf("%s: %w", *in, err)
	}
	active := finding.Dataset{Findings: d.Active()}
	if drafts := active.Drafts(); len(drafts) > 0 {
		if _, err := fmt.Fprintf(e.err, "warning: not reviewed yet: %s\n", strings.Join(drafts, ", ")); err != nil {
			return err
		}
	}
	var levels export.Severities
	if format.NeedsSeverity {
		if levels, err = severities(e, d, *file, *def, given); err != nil {
			return err
		}
	}
	result, err := format.Convert(d, export.Options{Severities: levels, TypicalCVSS: *cvss})
	if err != nil {
		return err
	}
	if *cvss {
		if err := cvssNotice(e, active.Findings); err != nil {
			return err
		}
	}
	if *out == "" {
		*out = filepath.Join("dist", format.File)
	}
	return write(e, *out, result, format.Target)
}

func cvssNotice(e env, findings []finding.Finding) error {
	var with []string
	for _, f := range findings {
		if f.TypicalCVSS != nil {
			with = append(with, f.ID)
		}
	}
	list := "none of the findings has one"
	if len(with) > 0 {
		list = strings.Join(with, ", ")
	}
	_, err := fmt.Fprintf(e.err, "warning: the CVSS vectors are typical values, not a rating; review every finding that has one: %s\n", list)
	return err
}

const answers = "severity.yaml"

func severities(e env, d finding.Dataset, path, def string, given map[string]bool) (export.Severities, error) {
	if given["severity-default"] {
		var err error
		if def, err = severity.Parse(def); err != nil {
			return nil, err
		}
	}
	batch := given["severity-file"] || given["severity-default"]
	var file *severity.File
	var err error
	switch {
	case given["severity-file"]:
		file, err = severity.Open(path, false)
	case !batch && e.interactive:
		if file, err = severity.Open(answers, true); err == nil {
			_, _ = fmt.Fprintf(e.err, "severities are read from and saved to %s\n", answers)
			err = severity.Ask(d.Active(), file, e.in, e.err)
		}
	}
	if err != nil {
		return nil, err
	}
	if file != nil {
		if unknown := file.Unknown(d.Findings); len(unknown) > 0 {
			_, _ = fmt.Fprintf(e.err, "warning: the severity file names unknown findings: %s\n", strings.Join(unknown, ", "))
		}
	}
	return severity.Resolve(d.Active(), file, def)
}

func newFinding(e env, fs *flag.FlagSet, args []string) error {
	dir := fs.String("findings", "findings", "")
	if err := parse(fs, args, 1); err != nil {
		return err
	}
	path, err := finding.New(*dir, fs.Arg(0))
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(e.out, path)
	return err
}

// approve asks for a terminal, so that no script or CI job approves a text.
func approve(e env, fs *flag.FlagSet, args []string) error {
	dir := fs.String("findings", "findings", "")
	if err := parse(fs, args, 1); err != nil {
		return err
	}
	if !e.interactive {
		return errors.New("approve runs only in a terminal: the maintainer approves a text after reading it")
	}
	hash, err := finding.Approve(*dir, fs.Arg(0), e.now())
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(e.out, "%s approved by %s, %s\n", fs.Arg(0), finding.Reviewer, hash)
	return err
}

func checkLinks(e env, fs *flag.FlagSet, args []string) error {
	dir := fs.String("findings", "findings", "")
	if err := parse(fs, args, 0); err != nil {
		return err
	}
	findings, err := finding.LoadDir(*dir)
	if err != nil {
		return err
	}
	count := map[links.State]int{}
	results := links.New().Check(context.Background(), findings)
	for _, r := range results {
		count[r.State]++
		if r.State == links.OK {
			continue
		}
		if _, err := fmt.Fprintf(e.out, "%-7s %s (%s): %s\n", r.State, r.URL, strings.Join(r.Used, ", "), r.Detail); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprintf(e.out, "%d URLs: %d ok, %d moved, %d unclear, %d failed\n",
		len(results), count[links.OK], count[links.Moved], count[links.Unclear], count[links.Failed]); err != nil {
		return err
	}
	if n := count[links.Failed]; n > 0 {
		return fmt.Errorf("%d references do not answer", n)
	}
	return nil
}

func write(e env, path string, data []byte, what string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil { //nolint:gosec // G703: the user names the file
		return err
	}
	if err := os.WriteFile(path, data, 0o644); err != nil { //nolint:gosec // G306: a file to share
		return err
	}
	_, err := fmt.Fprintf(e.out, "%s: %s\n", path, what)
	return err
}
