package cli

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/desonglll/ipa-signer/internal/domain"
)

func newIdentitiesCmd(app *App) *cobra.Command {
	var (
		p12Path        string
		p12Password    string
		p12PasswordEnv string
		showAll        bool
	)

	cmd := &cobra.Command{
		Use:     "identities",
		Aliases: []string{"certs", "cert"},
		GroupID: groupInspect,
		Short:   "List code-signing identities in macOS Keychain or a .p12 file",
		Long: `List available code-signing certificates in the macOS Keychain, or inspect the
identities contained inside a .p12 archive using an isolated ephemeral keychain.

When inspecting a .p12 file, Xcode-bundled Apple WWDR intermediate certificates
(G3/G6) are automatically loaded into the temporary keychain to evaluate trust.`,
		Example: `  # List valid signing identities in macOS Keychain
  ipa-signer identities

  # Include expired or untrusted identities
  ipa-signer identities --all

  # Inspect identities inside a .p12 file without modifying login Keychain
  ipa-signer identities --p12 ./cert.p12
  ipa-signer identities --p12 ./cert.p12 --p12-password-env P12_PWD --json`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			var (
				identities []domain.SigningIdentity
				err        error
			)

			if p12Path != "" {
				pwd, pwdErr := resolveP12Password(
					p12Password,
					cmd.Flags().Changed("p12-password"),
					p12PasswordEnv,
				)
				if pwdErr != nil {
					return pwdErr
				}
				ekc, kcErr := app.Container.Keychains.OpenP12(cmd.Context(), p12Path, pwd)
				if kcErr != nil {
					return kcErr
				}
				defer ekc.Close()
				identities, err = app.Container.Keychains.ListIdentities(cmd.Context(), ekc.Path(), true)
			} else {
				identities, err = app.Container.Keychains.ListIdentities(cmd.Context(), "", showAll)
			}
			if err != nil {
				return err
			}

			p := app.Printer()
			if app.Global.JSON {
				if identities == nil {
					identities = []domain.SigningIdentity{}
				}
				return p.PrintJSON(identities)
			}

			if len(identities) == 0 {
				if p12Path != "" {
					fmt.Fprintln(p.Out, p.Yellow("No code-signing identities found in this .p12 file."))
				} else {
					fmt.Fprintln(p.Out, p.Yellow("No valid code-signing identities found in Keychain."))
					if !showAll {
						fmt.Fprintln(p.Out, p.Dim("Hint: pass --all to include expired/untrusted identities, or --p12 to inspect a certificate file."))
					}
				}
				return nil
			}

			source := "macOS Keychain"
			if p12Path != "" {
				source = fmt.Sprintf(".p12 (%s)", p12Path)
			}
			fmt.Fprintf(p.Out, "%s\n", p.Bold(fmt.Sprintf("Code-signing identities in %s (%d):", source, len(identities))))
			for i, id := range identities {
				status := p.Green("valid")
				if !id.Valid {
					reason := id.StatusReason
					if reason == "" {
						reason = "invalid"
					}
					status = p.Red(reason)
				}
				fmt.Fprintf(p.Out, "  %d) %s  %q  [%s]\n", i+1, id.SHA1, id.Name, status)
			}
			return nil
		},
	}

	f := cmd.Flags()
	f.StringVar(&p12Path, "p12", "", "inspect identities inside a .p12 file (ephemeral keychain)")
	f.StringVar(&p12Password, "p12-password", "", "password for the .p12 file")
	f.StringVar(&p12PasswordEnv, "p12-password-env", "", "environment variable name containing the .p12 password")
	f.BoolVar(&showAll, "all", false, "include expired or untrusted identities")

	return cmd
}
