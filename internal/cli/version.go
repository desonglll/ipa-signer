package cli

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/desonglll/ipa-signer/internal/buildinfo"
)

func newVersionCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:     "version",
		GroupID: groupUtility,
		Short:   "Print version, build metadata, and platform information",
		Example: `  ipa-signer version
  ipa-signer version --json`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			info := buildinfo.Get()
			p := app.Printer()
			if app.Global.JSON {
				return p.PrintJSON(info)
			}
			fmt.Fprintf(p.Out, "%s %s\n", p.Bold("ipa-signer"), info.Version)
			p.KV("Commit", info.Commit)
			p.KV("Build Date", info.BuildDate)
			p.KV("Go Version", info.GoVersion)
			p.KV("Platform", fmt.Sprintf("%s/%s", info.OS, info.Arch))
			return nil
		},
	}
}
