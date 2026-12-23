package cli

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// FlagGroup organizes a subcommand's flags into logical sections in `--help`.
type FlagGroup struct {
	Title string
	Names []string
}

// ApplyGroupedUsage installs a custom UsageFunc rendering flags grouped by FlagGroup.
func ApplyGroupedUsage(cmd *cobra.Command, groups []FlagGroup) {
	cmd.SetUsageFunc(func(c *cobra.Command) error {
		out := c.OutOrStderr()
		fmt.Fprintf(out, "Usage:\n  %s\n", c.UseLine())
		if len(c.Aliases) > 0 {
			fmt.Fprintf(out, "\nAliases:\n  %s\n", c.NameAndAliases())
		}
		if c.HasExample() {
			fmt.Fprintf(out, "\nExamples:\n%s\n", c.Example)
		}

		localFlags := c.NonInheritedFlags()
		used := make(map[string]bool)
		for _, g := range groups {
			fs := pflag.NewFlagSet(g.Title, pflag.ContinueOnError)
			for _, name := range g.Names {
				if fl := localFlags.Lookup(name); fl != nil {
					fs.AddFlag(fl)
					used[name] = true
				}
			}
			usages := strings.TrimRight(fs.FlagUsages(), "\n")
			if usages != "" {
				fmt.Fprintf(out, "\n%s:\n%s\n", g.Title, usages)
			}
		}

		// Any local flags not listed in a group (e.g., --help)
		rest := pflag.NewFlagSet("Other", pflag.ContinueOnError)
		localFlags.VisitAll(func(fl *pflag.Flag) {
			if !used[fl.Name] && !fl.Hidden {
				rest.AddFlag(fl)
			}
		})
		if restUsages := strings.TrimRight(rest.FlagUsages(), "\n"); restUsages != "" {
			fmt.Fprintf(out, "\nOther Flags:\n%s\n", restUsages)
		}

		if c.HasAvailableInheritedFlags() {
			var buf bytes.Buffer
			buf.WriteString(c.InheritedFlags().FlagUsages())
			if inherited := strings.TrimRight(buf.String(), "\n"); inherited != "" {
				fmt.Fprintf(out, "\nGlobal Flags:\n%s\n", inherited)
			}
		}
		return nil
	})
}

// Printer handles TTY-aware ANSI styling, structured sections, and JSON output.
type Printer struct {
	Out      io.Writer
	Err      io.Writer
	JSONMode bool
	Color    bool
}

func NewPrinter(out, errOut io.Writer, jsonMode, noColor bool) *Printer {
	colorEnabled := !noColor && !jsonMode && os.Getenv("NO_COLOR") == "" && isTerminal(out)
	return &Printer{
		Out:      out,
		Err:      errOut,
		JSONMode: jsonMode,
		Color:    colorEnabled,
	}
}

func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) != 0
}

func (p *Printer) wrap(code, s string) string {
	if !p.Color {
		return s
	}
	return "\033[" + code + "m" + s + "\033[0m"
}

func (p *Printer) Bold(s string) string   { return p.wrap("1", s) }
func (p *Printer) Dim(s string) string    { return p.wrap("2", s) }
func (p *Printer) Red(s string) string    { return p.wrap("31", s) }
func (p *Printer) Green(s string) string  { return p.wrap("32", s) }
func (p *Printer) Yellow(s string) string { return p.wrap("33", s) }
func (p *Printer) Cyan(s string) string   { return p.wrap("36", s) }

func (p *Printer) Section(title string) {
	fmt.Fprintf(p.Out, "%s\n", p.Bold(p.Cyan("== "+title+" ==")))
}

func (p *Printer) KV(label, value string) {
	if value == "" {
		value = "-"
	}
	fmt.Fprintf(p.Out, "  %-12s %s\n", label+":", value)
}

func (p *Printer) Step(msg string) {
	if p.JSONMode {
		return
	}
	fmt.Fprintf(p.Out, "  %s\n", msg)
}

func (p *Printer) PrintJSON(v any) error {
	enc := json.NewEncoder(p.Out)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(v)
}

// PromptPassword reads a password from an interactive terminal without echoing characters.
func PromptPassword(prompt string) (string, error) {
	if !isTerminal(os.Stdin) {
		return "", nil
	}
	fmt.Fprint(os.Stderr, prompt)

	// Disable echo using POSIX stty on /dev/tty so zero extra terminal dependencies are needed.
	sttyOff := exec.Command("stty", "-echo")
	sttyOff.Stdin = os.Stdin
	echoDisabled := sttyOff.Run() == nil
	defer func() {
		if echoDisabled {
			sttyOn := exec.Command("stty", "echo")
			sttyOn.Stdin = os.Stdin
			_ = sttyOn.Run()
			fmt.Fprintln(os.Stderr)
		}
	}()

	reader := bufio.NewReader(os.Stdin)
	line, err := reader.ReadString('\n')
	if err != nil && len(line) == 0 {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}
