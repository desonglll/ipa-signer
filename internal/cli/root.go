package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/spf13/cobra"

	"github.com/desonglll/ipa-signer/internal/buildinfo"
	"github.com/desonglll/ipa-signer/internal/domain"
	"github.com/desonglll/ipa-signer/internal/service"
)

const (
	groupCore    = "core"
	groupInspect = "inspect"
	groupUtility = "utility"
)

// GlobalOptions holds persistent CLI flags shared across all subcommands.
type GlobalOptions struct {
	JSON    bool
	NoColor bool
	Verbose bool
}

// App bundles CLI dependencies and global options.
type App struct {
	Container *service.Container
	Global    GlobalOptions
	Out       io.Writer
	Err       io.Writer
}

func (a *App) Printer() *Printer {
	return NewPrinter(a.Out, a.Err, a.Global.JSON, a.Global.NoColor)
}

// NewRootCmd constructs the full Cobra command tree.
func NewRootCmd(container *service.Container, out, errOut io.Writer) *cobra.Command {
	app := &App{
		Container: container,
		Out:       out,
		Err:       errOut,
	}

	rootCmd := &cobra.Command{
		Use:   "ipa-signer",
		Short: "Sign, inspect, verify, and deploy iOS .ipa packages on macOS",
		Long: `ipa-signer is a standalone macOS command-line tool for re-signing, inspecting,
verifying, and deploying iOS .ipa packages.

Capabilities:
  • Sign using macOS Keychain identities or .p12 certificates (imported into an
    isolated ephemeral keychain with Xcode Apple WWDR intermediates; zero pollution)
  • Recursively sign embedded .dylib, .framework, .appex, and Watch bundles inside-out
  • Patch Info.plist metadata (bundle ID, display name, localized strings, version)
  • Discover connected/paired iOS devices (USB or Wi-Fi), pre-check UDIDs against
    provisioning profiles, and install + launch apps in a single command
  • Machine-readable --json output and shell completions for CI/CD automation`,
		Example: `  # List available signing identities in Keychain or a .p12 file
  ipa-signer identities
  ipa-signer identities --p12 ./cert.p12

  # List iOS devices and check whether each UDID is authorized by a profile
  ipa-signer devices --check-profile ./dev.mobileprovision

  # Re-sign an IPA with a .p12 certificate and install + launch on an iPhone
  ipa-signer sign app.ipa --p12 ./cert.p12 -p ./dev.mobileprovision --install --launch

  # Inspect or verify signature integrity and provisioning profile consistency
  ipa-signer inspect app_signed.ipa
  ipa-signer verify app_signed.ipa --json`,
		SilenceUsage:  true,
		SilenceErrors: true,
		Version:       buildinfo.Short(),
	}

	rootCmd.SetOut(out)
	rootCmd.SetErr(errOut)

	rootCmd.AddGroup(
		&cobra.Group{ID: groupCore, Title: "Core Workflows:"},
		&cobra.Group{ID: groupInspect, Title: "Inspection & Diagnostics:"},
		&cobra.Group{ID: groupUtility, Title: "Utilities:"},
	)

	pf := rootCmd.PersistentFlags()
	pf.BoolVar(&app.Global.JSON, "json", false, "output structured JSON (suitable for scripts and CI/CD)")
	pf.BoolVar(&app.Global.NoColor, "no-color", false, "disable ANSI color output (also respects NO_COLOR)")
	pf.BoolVarP(&app.Global.Verbose, "verbose", "v", false, "print verbose progress and per-component signing details")

	rootCmd.AddCommand(
		newSignCmd(app),
		newInstallCmd(app),
		newInspectCmd(app),
		newVerifyCmd(app),
		newIdentitiesCmd(app),
		newDevicesCmd(app),
		newVersionCmd(app),
	)

	rootCmd.SetCompletionCommandGroupID(groupUtility)
	rootCmd.SetHelpCommandGroupID(groupUtility)

	return rootCmd
}

// Execute runs the CLI and returns the process exit code.
func Execute(ctx context.Context, container *service.Container) int {
	cmd := NewRootCmd(container, os.Stdout, os.Stderr)
	if err := cmd.ExecuteContext(ctx); err != nil {
		if errors.Is(err, context.Canceled) {
			fmt.Fprintln(os.Stderr, "\nInterrupted.")
			return 130
		}
		var exitErr *ExitCodeError
		if errors.As(err, &exitErr) {
			return exitErr.Code
		}
		renderError(cmd, err)
		return 1
	}
	return 0
}

// ExitCodeError lets a command return a specific non-zero exit code when it has already printed output.
type ExitCodeError struct {
	Code int
}

func (e *ExitCodeError) Error() string {
	return fmt.Sprintf("exit status %d", e.Code)
}

func renderError(cmd *cobra.Command, err error) {
	jsonMode, _ := cmd.Flags().GetBool("json")
	noColor, _ := cmd.Flags().GetBool("no-color")
	p := NewPrinter(cmd.OutOrStdout(), cmd.ErrOrStderr(), jsonMode, noColor)

	var derr *domain.Error
	if jsonMode {
		payload := map[string]any{
			"ok":    false,
			"error": err.Error(),
		}
		if errors.As(err, &derr) {
			payload["kind"] = derr.Kind
			payload["message"] = derr.Message
			if derr.Suggestion != "" {
				payload["suggestion"] = derr.Suggestion
			}
		}
		_ = p.PrintJSON(payload)
		return
	}

	if errors.As(err, &derr) {
		fmt.Fprintf(p.Err, "%s [%s]: %s\n", p.Red(p.Bold("error")), derr.Kind, derr.Message)
		if derr.Suggestion != "" {
			fmt.Fprintf(p.Err, "%s: %s\n", p.Yellow("hint"), derr.Suggestion)
		}
		return
	}
	fmt.Fprintf(p.Err, "%s: %v\n", p.Red(p.Bold("error")), err)
}

func resolveP12Password(direct string, directSet bool, envName string) (string, error) {
	if directSet {
		return direct, nil
	}
	if envName != "" {
		val, ok := os.LookupEnv(envName)
		if !ok {
			return "", domain.NewError(
				domain.ErrKindInvalidInput,
				fmt.Sprintf("environment variable %s is not set", envName),
				fmt.Sprintf("Export %s before running, or pass --p12-password.", envName),
				nil,
			)
		}
		return val, nil
	}
	if envVal, ok := os.LookupEnv("IPA_SIGNER_P12_PASSWORD"); ok {
		return envVal, nil
	}
	return PromptPassword("Enter .p12 password (leave empty if none): ")
}
