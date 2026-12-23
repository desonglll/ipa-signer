package cli

import (
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"github.com/desonglll/ipa-signer/internal/domain"
	"github.com/desonglll/ipa-signer/internal/service"
)

func newDevicesCmd(app *App) *cobra.Command {
	var (
		showAll      bool
		checkProfile string
		timeout      time.Duration
	)

	cmd := &cobra.Command{
		Use:     "devices",
		Aliases: []string{"dev"},
		GroupID: groupInspect,
		Short:   "List connected or paired iOS devices (UDID, OS version, transport)",
		Long: `Discover connected or network-paired Apple devices using Xcode devicectl
(with automatic fallback to libimobiledevice).

Use --check-profile to check whether each device's UDID is authorized by a
given .mobileprovision file.`,
		Example: `  # List all iOS / iPadOS devices
  ipa-signer devices

  # Check each device UDID against a provisioning profile
  ipa-signer devices --check-profile ./dev.mobileprovision

  # List all Apple devices (Watch, TV, Vision) as JSON
  ipa-signer devices --all --json`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			devices, err := app.Container.Deployer.ListDevices(cmd.Context(), showAll, timeout)
			if err != nil {
				return err
			}

			var prof *domain.ProvisioningProfile
			if checkProfile != "" {
				parsed, pErr := app.Container.Provisions.Parse(cmd.Context(), checkProfile)
				if pErr != nil {
					return pErr
				}
				prof = parsed
			}

			p := app.Printer()
			if app.Global.JSON {
				type deviceRow struct {
					domain.IOSDevice
					ProfileAuthorized   *bool  `json:"profile_authorized,omitempty"`
					ProfileCheckMessage string `json:"profile_check_message,omitempty"`
				}
				rows := make([]deviceRow, 0, len(devices))
				for _, d := range devices {
					row := deviceRow{IOSDevice: d}
					if prof != nil {
						mismatch := service.CheckDeviceInProfile(d, prof)
						ok := mismatch == ""
						row.ProfileAuthorized = &ok
						row.ProfileCheckMessage = mismatch
					}
					rows = append(rows, row)
				}
				return p.PrintJSON(rows)
			}

			if len(devices) == 0 {
				fmt.Fprintln(p.Out, p.Yellow("No connected or paired iOS devices found."))
				fmt.Fprintln(p.Out, p.Dim("Hint: connect via USB, tap 'Trust This Computer', or pass --all to include non-iOS devices."))
				return nil
			}

			title := "Discovered iOS devices"
			if showAll {
				title = "Discovered Apple devices"
			}
			fmt.Fprintf(p.Out, "%s\n", p.Bold(fmt.Sprintf("%s (%d):", title, len(devices))))
			for i, d := range devices {
				osDesc := fmt.Sprintf("%s %s", dashIfEmpty(d.Platform), dashIfEmpty(d.OSVersion))
				if d.OSBuild != "" {
					osDesc += fmt.Sprintf(" (%s)", d.OSBuild)
				}
				pair := dashIfEmpty(d.PairingState)
				if d.IsPaired() {
					pair = p.Green(pair)
				} else {
					pair = p.Yellow(pair)
				}
				model := d.Model
				if model == "" {
					model = dashIfEmpty(d.ProductFamily)
				}
				fmt.Fprintf(p.Out, "  %d) %s  [%s | %s | %s | %s]\n",
					i+1, p.Bold(d.Name), model, osDesc, d.TransportLabel(), pair,
				)
				fmt.Fprintf(p.Out, "     UDID: %s   CoreDevice ID: %s\n", dashIfEmpty(d.UDID), dashIfEmpty(d.Identifier))
				if prof != nil {
					if mismatch := service.CheckDeviceInProfile(d, prof); mismatch == "" {
						fmt.Fprintf(p.Out, "     Profile (%s): %s\n", prof.Name, p.Green("authorized"))
					} else {
						fmt.Fprintf(p.Out, "     Profile (%s): %s\n", prof.Name, p.Red("not authorized"))
					}
				}
			}
			return nil
		},
	}

	f := cmd.Flags()
	f.BoolVar(&showAll, "all", false, "include non-iOS Apple devices (Watch, Apple TV, Vision Pro)")
	f.StringVar(&checkProfile, "check-profile", "", "check whether each device UDID is authorized in the given .mobileprovision")
	f.DurationVar(&timeout, "timeout", 15*time.Second, "device discovery timeout")

	return cmd
}
