package cli

import (
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"github.com/desonglll/ipa-signer/internal/service"
)

func newInstallCmd(app *App) *cobra.Command {
	var (
		deviceQuery       string
		launch            bool
		ignoreDeviceCheck bool
		timeout           time.Duration
		discoverTimeout   time.Duration
	)

	cmd := &cobra.Command{
		Use:     "install <app.ipa | App.app>",
		Aliases: []string{"deploy"},
		GroupID: groupCore,
		Short:   "Install a signed .ipa or .app bundle onto an iOS device",
		Long: `Install a signed .ipa archive or extracted .app bundle onto a connected or paired
iOS device via Xcode devicectl (or libimobiledevice fallback).

Before installing, the target device UDID is checked against the bundle's embedded
provisioning profile (Enterprise profiles are permitted on all devices).`,
		Example: `  # Auto-select when a single iOS device is connected
  ipa-signer install app_signed.ipa

  # Install and immediately launch the app
  ipa-signer install app_signed.ipa --launch

  # Target a specific device by name or UDID
  ipa-signer install app_signed.ipa -d "Mike's iPhone" --launch
  ipa-signer install app_signed.ipa -d 00008130-001240E81AE2001C`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			p := app.Printer()
			dev, err := app.Container.Deployer.ResolveDevice(cmd.Context(), deviceQuery, discoverTimeout)
			if err != nil {
				return err
			}

			res, err := app.Container.Deployer.Install(cmd.Context(), service.DeployOptions{
				TargetPath:        args[0],
				Device:            dev,
				Launch:            launch,
				IgnoreDeviceCheck: ignoreDeviceCheck,
				Timeout:           timeout,
			}, p.Step)
			if err != nil {
				return err
			}

			if app.Global.JSON {
				return p.PrintJSON(res)
			}

			fmt.Fprintln(p.Out)
			fmt.Fprintln(p.Out, p.Green(p.Bold("Installation completed.")))
			p.KV("Device", fmt.Sprintf("%s (%s)", res.Device.Name, res.Device.TargetID()))
			p.KV("App Bundle", res.AppName)
			p.KV("Bundle ID", res.BundleID)
			if res.Launched {
				status := p.Green("running")
				if res.PID != nil {
					status += fmt.Sprintf(" (PID %d)", *res.PID)
				}
				p.KV("Launch", status)
			}
			return nil
		},
	}

	f := cmd.Flags()
	f.StringVarP(&deviceQuery, "device", "d", "", "target device by UDID, name, or CoreDevice ID (optional if only one device)")
	f.BoolVar(&launch, "launch", false, "launch the app on the device immediately after installation")
	f.BoolVar(&ignoreDeviceCheck, "ignore-device-check", false, "skip checking device UDID against embedded.mobileprovision")
	f.DurationVar(&timeout, "timeout", 180*time.Second, "installation timeout (e.g. 3m, 180s)")
	f.DurationVar(&discoverTimeout, "discover-timeout", 15*time.Second, "device discovery timeout")

	return cmd
}
