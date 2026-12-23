package cli

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/desonglll/ipa-signer/internal/domain"
)

func newInspectCmd(app *App) *cobra.Command {
	var showDevices bool

	cmd := &cobra.Command{
		Use:     "inspect <app.ipa | App.app | profile.mobileprovision>",
		GroupID: groupInspect,
		Short:   "Inspect metadata, code signature, and provisioning profile details",
		Long: `Inspect an .ipa archive, extracted .app bundle, or standalone .mobileprovision file:
  • Info.plist metadata (bundle ID, display name, version, minimum iOS, Frameworks, PlugIns)
  • Code signature details (authority chain, team ID, CDHash, leaf cert SHA-1, entitlements)
  • Provisioning profile metadata (type, expiration, provisioned device UDIDs, certificates)`,
		Example: `  # Inspect an IPA archive
  ipa-signer inspect app.ipa

  # Include all provisioned device UDIDs
  ipa-signer inspect app.ipa --show-devices

  # Inspect a standalone .mobileprovision profile
  ipa-signer inspect dev.mobileprovision --show-devices

  # Output machine-readable JSON
  ipa-signer inspect app.ipa --json`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			target := args[0]
			p := app.Printer()

			if strings.EqualFold(filepath.Ext(target), ".mobileprovision") {
				prof, err := app.Container.Inspector.InspectProfile(cmd.Context(), target)
				if err != nil {
					return err
				}
				if app.Global.JSON {
					if !showDevices {
						clone := *prof
						clone.ProvisionedDevices = nil
						return p.PrintJSON(&clone)
					}
					return p.PrintJSON(prof)
				}
				p.Section(fmt.Sprintf("Provisioning Profile (%s)", filepath.Base(target)))
				printProfile(p, prof, showDevices)
				printEntitlements(p, prof.Entitlements)
				return nil
			}

			report, err := app.Container.Inspector.InspectTarget(cmd.Context(), target)
			if err != nil {
				return err
			}

			if app.Global.JSON {
				if !showDevices && report.ProvisioningProfile != nil {
					clone := *report
					profClone := *report.ProvisioningProfile
					profClone.ProvisionedDevices = nil
					clone.ProvisioningProfile = &profClone
					return p.PrintJSON(&clone)
				}
				return p.PrintJSON(report)
			}

			printInspectionReport(p, report, showDevices)
			return nil
		},
	}

	cmd.Flags().BoolVar(&showDevices, "show-devices", false, "list all provisioned device UDIDs in the profile")
	return cmd
}

func printInspectionReport(p *Printer, report *domain.InspectionReport, showDevices bool) {
	a := report.App
	sig := report.Signature

	p.Section("App Metadata (Info.plist)")
	p.KV("App Bundle", a.AppName)
	display := a.DisplayName
	if display == "" {
		display = a.BundleName
	}
	p.KV("Display Name", display)
	p.KV("Bundle ID", a.BundleID)
	p.KV("Version", fmt.Sprintf("%s (Build %s)", dashIfEmpty(a.ShortVersion), dashIfEmpty(a.BuildVersion)))
	p.KV("Minimum OS", "iOS "+dashIfEmpty(a.MinimumOSVersion))
	p.KV("Executable", a.Executable)
	if len(a.Frameworks) > 0 {
		p.KV("Frameworks", fmt.Sprintf("%d (%s)", len(a.Frameworks), strings.Join(a.Frameworks, ", ")))
	}
	if len(a.Plugins) > 0 {
		p.KV("PlugIns", strings.Join(a.Plugins, ", "))
	}
	if len(a.WatchApps) > 0 {
		p.KV("Watch Apps", strings.Join(a.WatchApps, ", "))
	}

	fmt.Fprintln(p.Out)
	p.Section("Code Signature (codesign)")
	if !sig.Signed {
		p.KV("Status", p.Red("unsigned / invalid"))
		if sig.RawError != "" {
			p.KV("Details", sig.RawError)
		}
	} else {
		p.KV("Status", p.Green("signed"))
		p.KV("Identifier", sig.Identifier)
		p.KV("Team ID", sig.TeamIdentifier)
		p.KV("CDHash", sig.CDHash)
		p.KV("Format", sig.Format)
		ts := sig.Timestamp
		if ts == "" {
			ts = sig.SignedTime
		}
		p.KV("Signed Time", ts)
		if sig.LeafCertSHA1 != "" {
			p.KV("Cert SHA-1", sig.LeafCertSHA1)
		}
		if len(sig.Authorities) > 0 {
			fmt.Fprintln(p.Out, "  Authorities:")
			for i, auth := range sig.Authorities {
				fmt.Fprintf(p.Out, "    %d. %s\n", i+1, auth)
			}
		}
		printEntitlements(p, sig.Entitlements)
	}

	fmt.Fprintln(p.Out)
	p.Section("Provisioning Profile (embedded.mobileprovision)")
	switch {
	case report.ProvisioningProfile != nil:
		printProfile(p, report.ProvisioningProfile, showDevices)
	case report.ProfileError != "":
		fmt.Fprintf(p.Out, "  %s: %s\n", p.Red("parse error"), report.ProfileError)
	default:
		fmt.Fprintf(p.Out, "  %s\n", p.Yellow("no embedded.mobileprovision found"))
	}
}

func printProfile(p *Printer, prof *domain.ProvisioningProfile, showDevices bool) {
	p.KV("Name", prof.Name)
	p.KV("UUID", prof.UUID)
	p.KV("Type", prof.Type)
	teamDesc := fmt.Sprintf("%s (%s)", dashIfEmpty(prof.TeamName), dashIfEmpty(strings.Join(prof.TeamIDs, ", ")))
	p.KV("Team", teamDesc)
	p.KV("App ID", prof.ApplicationID)
	if prof.CreationDate != nil {
		p.KV("Created", prof.CreationDate.Local().Format(time.DateTime))
	}
	if prof.ExpirationDate != nil {
		expStr := prof.ExpirationDate.Local().Format(time.DateTime)
		switch {
		case prof.IsExpired:
			p.KV("Expires", p.Red(expStr+" [EXPIRED]"))
		case prof.DaysUntilExpiration != nil && *prof.DaysUntilExpiration < 30:
			p.KV("Expires", p.Yellow(fmt.Sprintf("%s (%d days remaining)", expStr, *prof.DaysUntilExpiration)))
		case prof.DaysUntilExpiration != nil:
			p.KV("Expires", p.Green(fmt.Sprintf("%s (%d days remaining)", expStr, *prof.DaysUntilExpiration)))
		default:
			p.KV("Expires", expStr)
		}
	}

	if prof.ProvisionsAllDevices {
		p.KV("Devices", "all devices (Enterprise)")
	} else {
		p.KV("Devices", fmt.Sprintf("%d provisioned", prof.ProvisionedCount))
		if showDevices && len(prof.ProvisionedDevices) > 0 {
			for _, udid := range prof.ProvisionedDevices {
				fmt.Fprintf(p.Out, "    - %s\n", udid)
			}
		}
	}

	if len(prof.Certificates) > 0 {
		fmt.Fprintf(p.Out, "  Certificates (%d):\n", len(prof.Certificates))
		for _, c := range prof.Certificates {
			if c.Subject != "" {
				fmt.Fprintf(p.Out, "    - %s  %s\n", c.SHA1, c.Subject)
			} else {
				fmt.Fprintf(p.Out, "    - %s\n", c.SHA1)
			}
		}
	}
}

func printEntitlements(p *Printer, ent map[string]any) {
	if len(ent) == 0 {
		return
	}
	keys := make([]string, 0, len(ent))
	for k := range ent {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	fmt.Fprintln(p.Out, "  Entitlements:")
	for _, k := range keys {
		fmt.Fprintf(p.Out, "    - %s: %v\n", k, ent[k])
	}
}

func dashIfEmpty(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}
