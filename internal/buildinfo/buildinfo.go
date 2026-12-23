package buildinfo

import (
	"fmt"
	"runtime"
)

// Populated at build time via -ldflags "-X ...".
var (
	Version   = "2.0.0-dev"
	Commit    = "none"
	BuildDate = "unknown"
)

type Info struct {
	Version   string `json:"version"`
	Commit    string `json:"commit"`
	BuildDate string `json:"build_date"`
	GoVersion string `json:"go_version"`
	OS        string `json:"os"`
	Arch      string `json:"arch"`
}

func Get() Info {
	return Info{
		Version:   Version,
		Commit:    Commit,
		BuildDate: BuildDate,
		GoVersion: runtime.Version(),
		OS:        runtime.GOOS,
		Arch:      runtime.GOARCH,
	}
}

func Short() string {
	return fmt.Sprintf("%s (%s, %s/%s)", Version, Commit, runtime.GOOS, runtime.GOARCH)
}
