package cli

import (
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/desonglll/ipa-signer/internal/domain"
)

func newSignCmd(app *App) *cobra.Command {
	var (
		output                string
		profile               string
		identity              string
		p12Path               string
		p12Password           string
		p12PasswordEnv        string
		bundleID              string
		displayName           string
		appVersion            string
		buildVersion          string
		entitlements          string
		extensionProfiles     []string
		removePlugins         bool
		removeWatch           bool
		allowUntrusted        bool
		ignoreProfileChecks   bool
		preserveWildcardAppID bool
		timestamp             string
		noVerify              bool
		install               bool
		deviceQuery           string
		launch                bool
		installTimeout        time.Duration
	)

	cmd := &cobra.Command{
		Use:     "sign <input.ipa>",
		GroupID: groupCore,
		Short:   "Re-sign an IPA archive (Keychain or .p12) and optionally deploy to a device",
		Long: `Re-sign an iOS .ipa package using a macOS Keychain identity or a .p12 certificate.

Pipeline:
  1. When --install, --device, or --launch is set, discover the target iOS device and
     pre-check its UDID against the provisioning profile before signing.
  2. When --p12 is given, import the certificate and Xcode Apple WWDR intermediates
     into an isolated ephemeral keychain (automatically destroyed on exit).
  3. Extract the IPA, apply Info.plist / InfoPlist.strings / nested bundle ID patches,
     and embed the provisioning profile.
  4. Sign nested binaries and bundles inside-out (.dylib, .framework, .appex, Watch),
     then sign the main .app bundle with resolved entitlements.
  5. Verify with 'codesign --verify --deep --strict', repack atomically, and optionally
     install and launch on the target device.`,
		Example: `  # 1. Re-sign using a Keychain identity and provisioning profile
  ipa-signer sign app.ipa \
    -s "Apple Distribution: Example Corp (TEAMID)" \
    -p ./adhoc.mobileprovision \
    -o app_signed.ipa

  # 2. Re-sign with a .p12 file and install + launch on a connected iPhone
  export IPA_SIGNER_P12_PASSWORD="secret"
  ipa-signer sign app.ipa \
    --p12 ./cert.p12 \
    -p ./dev.mobileprovision \
    --install --launch

  # 3. Override bundle ID, display name, version, and deploy to a named device
  ipa-signer sign app.ipa \
    --p12 ./cert.p12 --p12-password-env P12_PWD \
    -p ./dev.mobileprovision \
    -b com.example.beta \
    -n "Example Beta" \
    --app-version 2.1.0 \
    --build-version 20261223 \
    -d "Mike's iPhone" --launch

  # 4. Sign with per-extension profiles or strip PlugIns/Watch bundles
  ipa-signer sign app.ipa -s <SHA1> -p main.mobileprovision \
    --extension-profile ShareExt.appex=share.mobileprovision
  ipa-signer sign app.ipa -s <SHA1> -p main.mobileprovision --remove-plugins --remove-watch`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			inputIPA := args[0]
			outPath := output
			if outPath == "" {
				outPath = defaultSignedPath(inputIPA)
			}

			if timestamp != "none" && timestamp != "auto" {
				return domain.NewError(
					domain.ErrKindInvalidInput,
					fmt.Sprintf("invalid --timestamp value: %q", timestamp),
					"Supported values are 'none' (offline-friendly, default) or 'auto' (Apple TSA).",
					nil,
				)
			}

			var resolvedPwd string
			if p12Path != "" {
				pwd, err := resolveP12Password(
					p12Password,
					cmd.Flags().Changed("p12-password"),
					p12PasswordEnv,
				)
				if err != nil {
					return err
				}
				resolvedPwd = pwd
			}

			extMap, err := parseExtensionProfiles(extensionProfiles)
			if err != nil {
				return err
			}

			p := app.Printer()
			opts := domain.SignOptions{
				InputIPA:              inputIPA,
				OutputIPA:             outPath,
				ProfilePath:           profile,
				IdentityQuery:         identity,
				P12Path:               p12Path,
				P12Password:           resolvedPwd,
				BundleID:              bundleID,
				DisplayName:           displayName,
				ShortVersion:          appVersion,
				BuildVersion:          buildVersion,
				EntitlementsPath:      entitlements,
				ExtensionProfiles:     extMap,
				RemovePlugins:         removePlugins,
				RemoveWatch:           removeWatch,
				AllowUntrusted:        allowUntrusted,
				IgnoreProfileChecks:   ignoreProfileChecks,
				PreserveWildcardAppID: preserveWildcardAppID,
				Timestamp:             timestamp,
				VerifyAfterSign:       !noVerify,
				InstallAfterSign:      install,
				DeviceQuery:           deviceQuery,
				LaunchAfterInstall:    launch,
				InstallTimeout:        installTimeout,
				Verbose:               app.Global.Verbose,
			}

			res, signErr := app.Container.Signer.Sign(cmd.Context(), opts, p.Step)
			if signErr != nil {
				if res != nil && res.OutputIPA != "" && !app.Global.JSON {
					fmt.Fprintln(p.Out)
					fmt.Fprintf(p.Out, "%s (saved to %s)\n", p.Green("IPA signing succeeded"), res.OutputIPA)
				}
				return signErr
			}

			if app.Global.JSON {
				return p.PrintJSON(res)
			}

			fmt.Fprintln(p.Out)
			fmt.Fprintln(p.Out, p.Green(p.Bold("IPA signed successfully.")))
			p.KV("Output", res.OutputIPA)
			p.KV("App Bundle", res.AppName)
			p.KV("Bundle ID", res.BundleID)
			p.KV("Identity", fmt.Sprintf("%s (%s)", res.IdentityName, res.IdentitySHA1))
			if res.ProfileName != "" {
				p.KV("Profile", res.ProfileName)
			}
			p.KV("Components", fmt.Sprintf("%d signed", len(res.SignedComponents)))

			if res.Install != nil {
				fmt.Fprintln(p.Out)
				fmt.Fprintln(p.Out, p.Green(p.Bold("Installed onto iOS device.")))
				p.KV("Device", fmt.Sprintf("%s (%s)", res.Install.Device.Name, res.Install.Device.TargetID()))
				if res.Install.Launched {
					status := p.Green("running")
					if res.Install.PID != nil {
						status += fmt.Sprintf(" (PID %d)", *res.Install.PID)
					}
					p.KV("Launch", status)
				}
			}
			return nil
		},
	}

	f := cmd.Flags()
	// Signing & Provisioning
	f.StringVarP(&profile, "profile", "p", "", "path to .mobileprovision provisioning profile")
	f.StringVarP(&identity, "identity", "s", "", `signing identity name or 40-char SHA-1 (required for Keychain; "-" for ad-hoc)`)
	f.StringVar(&p12Path, "p12", "", "path to .p12 certificate file (imported into isolated ephemeral keychain)")
	f.StringVar(&p12Password, "p12-password", "", "password for .p12 (defaults to IPA_SIGNER_P12_PASSWORD or hidden prompt)")
	f.StringVar(&p12PasswordEnv, "p12-password-env", "", "environment variable name containing the .p12 password")
	f.StringVar(&entitlements, "entitlements", "", "path to custom entitlements .plist (overrides profile entitlements)")
	f.StringArrayVar(&extensionProfiles, "extension-profile", nil, "per-extension profile mapping <name-or-bundle-id>=<path> (repeatable)")

	// Metadata Mutation
	f.StringVarP(&bundleID, "bundle-id", "b", "", "override CFBundleIdentifier (syncs matching nested extension prefixes)")
	f.StringVarP(&displayName, "display-name", "n", "", "override CFBundleDisplayName (updates Info.plist and InfoPlist.strings)")
	f.StringVar(&appVersion, "app-version", "", "override CFBundleShortVersionString (e.g. 2.1.0)")
	f.StringVar(&buildVersion, "build-version", "", "override CFBundleVersion (e.g. 20261223)")
	f.BoolVar(&removePlugins, "remove-plugins", false, "remove PlugIns directory before signing")
	f.BoolVar(&removeWatch, "remove-watch", false, "remove Watch app bundles before signing")

	// Device Deployment
	f.BoolVar(&install, "install", false, "install the signed IPA onto a connected iOS device (auto-selects single device)")
	f.StringVarP(&deviceQuery, "device", "d", "", "target iOS device by UDID, name, or CoreDevice ID (implies --install)")
	f.BoolVar(&launch, "launch", false, "launch the app on the device after installation (implies --install)")
	f.DurationVar(&installTimeout, "install-timeout", 180*time.Second, "device installation timeout (e.g. 3m, 180s)")

	// Output & Advanced
	f.StringVarP(&output, "output", "o", "", "output .ipa path (default: <input>_signed.ipa; safe for in-place overwrite)")
	f.StringVar(&timestamp, "timestamp", "none", "codesign timestamp policy: 'none' (offline) or 'auto' (Apple TSA)")
	f.BoolVar(&allowUntrusted, "allow-untrusted", false, "allow untrusted/self-signed certificates")
	f.BoolVar(&ignoreProfileChecks, "ignore-profile-checks", false, "ignore profile expiration, certificate, bundle ID, and device UDID checks")
	f.BoolVar(&preserveWildcardAppID, "preserve-wildcard-app-id", false, "keep wildcard application-identifier (e.g. TEAM.*) from profile for in-place upgrades")
	f.BoolVar(&noVerify, "no-verify", false, "skip post-sign 'codesign --verify --deep --strict' check")

	ApplyGroupedUsage(cmd, []FlagGroup{
		{
			Title: "Signing & Provisioning",
			Names: []string{"profile", "identity", "p12", "p12-password", "p12-password-env", "entitlements", "extension-profile", "preserve-wildcard-app-id"},
		},
		{
			Title: "Metadata Mutation",
			Names: []string{"bundle-id", "display-name", "app-version", "build-version", "remove-plugins", "remove-watch"},
		},
		{
			Title: "Device Deployment",
			Names: []string{"install", "device", "launch", "install-timeout"},
		},
		{
			Title: "Output & Advanced",
			Names: []string{"output", "timestamp", "allow-untrusted", "ignore-profile-checks", "no-verify"},
		},
	})

	return cmd
}

func defaultSignedPath(inputIPA string) string {
	ext := filepath.Ext(inputIPA)
	if ext == "" {
		return inputIPA + "_signed.ipa"
	}
	return strings.TrimSuffix(inputIPA, ext) + "_signed" + ext
}

func parseExtensionProfiles(items []string) (map[string]string, error) {
	out := make(map[string]string, len(items))
	for _, raw := range items {
		k, v, ok := strings.Cut(raw, "=")
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if !ok || k == "" || v == "" {
			return nil, domain.NewError(
				domain.ErrKindInvalidInput,
				fmt.Sprintf("invalid --extension-profile argument: %q", raw),
				"Expected format: <extension-name-or-bundle-id>=<path.mobileprovision>.",
				nil,
			)
		}
		out[k] = v
	}
	return out, nil
}
