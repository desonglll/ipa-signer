package domain

import (
	"context"
	"time"
)

// ExecResult holds stdout/stderr/exit status from an external OS command.
type ExecResult struct {
	Stdout   []byte
	Stderr   []byte
	ExitCode int
}

// CommandRunner abstracts external subprocess execution for clean testability.
type CommandRunner interface {
	Run(ctx context.Context, dir string, name string, args ...string) (ExecResult, error)
	RunWithStdin(ctx context.Context, dir string, stdin []byte, name string, args ...string) (ExecResult, error)
	LookPath(file string) (string, error)
}

// EphemeralKeychain represents an isolated temporary keychain loaded from a .p12 file.
type EphemeralKeychain interface {
	Path() string
	Close() error
}

// KeychainStore queries macOS signing identities and manages temporary .p12 keychains.
type KeychainStore interface {
	ListIdentities(ctx context.Context, keychainPath string, includeInvalid bool) ([]SigningIdentity, error)
	OpenP12(ctx context.Context, p12Path string, password string) (EphemeralKeychain, error)
}

// ProvisionParser decodes and validates Apple .mobileprovision files.
type ProvisionParser interface {
	Parse(ctx context.Context, path string) (*ProvisioningProfile, error)
}

// InfoPlistPatch specifies optional metadata fields to update inside Info.plist.
type InfoPlistPatch struct {
	BundleID     string
	DisplayName  string
	ShortVersion string
	BuildVersion string
}

// PlistEditor reads and writes XML/binary plists and InfoPlist.strings.
type PlistEditor interface {
	ReadMap(path string) (map[string]any, int, error)
	WriteMap(path string, data map[string]any, format int) error
	UpdateInfoPlist(ctx context.Context, appDir string, patch InfoPlistPatch) ([]PlistChange, error)
	SyncNestedBundleIDs(appDir string, oldBundleID string, newBundleID string) ([]NestedBundleChange, error)
}

// ArchiveManager extracts and atomically repacks .ipa archives.
type ArchiveManager interface {
	ExtractIPA(ctx context.Context, ipaPath string, destDir string) (appDir string, err error)
	FindAppBundle(rootDir string) (string, error)
	RepackIPA(ctx context.Context, workDir string, outputIPA string) error
}

// CodeSignRequest configures a single `codesign` invocation.
type CodeSignRequest struct {
	TargetPath       string
	Identity         string
	KeychainPath     string
	EntitlementsPath string
	Timestamp        string // "none" or "auto"
}

// CodeSigner wraps macOS `codesign` operations.
type CodeSigner interface {
	Sign(ctx context.Context, req CodeSignRequest) error
	Verify(ctx context.Context, bundlePath string) error
	Inspect(ctx context.Context, bundlePath string) (CodeSignatureInfo, error)
	ExtractEntitlements(ctx context.Context, bundlePath string) (map[string]any, error)
}

// DeviceManager discovers iOS devices and handles app installation and launch.
type DeviceManager interface {
	ListDevices(ctx context.Context, includeAll bool, timeout time.Duration) ([]IOSDevice, error)
	InstallApp(ctx context.Context, appOrIPA string, device IOSDevice, timeout time.Duration) (installedURL string, err error)
	LaunchApp(ctx context.Context, bundleID string, device IOSDevice, timeout time.Duration) (pid *int, err error)
}
