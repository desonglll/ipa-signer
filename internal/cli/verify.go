package cli

import (
	"fmt"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/desonglll/ipa-signer/internal/domain"
)

func newVerifyCmd(app *App) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "verify <app.ipa | App.app>",
		GroupID: groupInspect,
		Short:   "Verify signature integrity, profile validity, and bundle consistency",
		Long: `Run comprehensive signature and provisioning checks on an .ipa or .app bundle:
  1. bundle_structure      Verify Payload/*.app structure and main executable
  2. codesign_integrity    Run 'codesign --verify --deep --strict'
  3. provisioning_profile  Verify embedded.mobileprovision presence and decoding
  4. profile_expiration    Check expiration (warn < 30 days, fail if expired)
  5. bundle_id_match       Match Info.plist CFBundleIdentifier against profile App ID
  6. team_id_match         Match code signature TeamIdentifier against profile Team ID
  7. certificate_match     Verify leaf signing cert SHA-1 is listed in the profile
  8. entitlements_match    Match entitlements application-identifier against bundle ID

Exits with status 0 when all checks pass, or 1 if any check fails.`,
		Example: `  ipa-signer verify app_signed.ipa
  ipa-signer verify app_signed.ipa --json`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			report, err := app.Container.Inspector.VerifyTarget(cmd.Context(), args[0])
			if err != nil {
				return err
			}

			p := app.Printer()
			if app.Global.JSON {
				if err := p.PrintJSON(report); err != nil {
					return err
				}
				if !report.OK {
					return &ExitCodeError{Code: 1}
				}
				return nil
			}

			p.Section(fmt.Sprintf("Verification Report: %s", filepath.Base(args[0])))
			for _, chk := range report.Checks {
				var badge string
				switch chk.Status {
				case domain.CheckPass:
					badge = p.Green("PASS")
				case domain.CheckWarn:
					badge = p.Yellow("WARN")
				default:
					badge = p.Red("FAIL")
				}
				fmt.Fprintf(p.Out, "  [%s] %-22s %s\n", badge, chk.Name, chk.Message)
			}

			fmt.Fprintln(p.Out)
			if report.OK {
				fmt.Fprintln(p.Out, p.Green(p.Bold("Verification passed.")))
				return nil
			}
			fmt.Fprintln(p.Out, p.Red(p.Bold("Verification failed.")))
			return &ExitCodeError{Code: 1}
		},
	}

	return cmd
}
