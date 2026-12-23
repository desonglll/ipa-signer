package service

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/desonglll/ipa-signer/internal/domain"
)

// DeployOptions configures installation onto an iOS device.
type DeployOptions struct {
	TargetPath        string
	Device            domain.IOSDevice
	Launch            bool
	IgnoreDeviceCheck bool
	Timeout           time.Duration
}

// DeployService orchestrates iOS device listing, UDID validation, installation, and app launch.
type DeployService struct {
	devices    domain.DeviceManager
	archiver   domain.ArchiveManager
	plists     domain.PlistEditor
	provisions domain.ProvisionParser
}

func NewDeployService(
	devices domain.DeviceManager,
	archiver domain.ArchiveManager,
	plists domain.PlistEditor,
	provisions domain.ProvisionParser,
) *DeployService {
	return &DeployService{
		devices:    devices,
		archiver:   archiver,
		plists:     plists,
		provisions: provisions,
	}
}

func (d *DeployService) ListDevices(ctx context.Context, includeAll bool, timeout time.Duration) ([]domain.IOSDevice, error) {
	return d.devices.ListDevices(ctx, includeAll, timeout)
}

func (d *DeployService) ResolveDevice(ctx context.Context, query string, timeout time.Duration) (domain.IOSDevice, error) {
	devices, err := d.devices.ListDevices(ctx, false, timeout)
	if err != nil {
		return domain.IOSDevice{}, err
	}
	return SelectDevice(devices, query)
}

func (d *DeployService) Install(ctx context.Context, opts DeployOptions, progress domain.ProgressFunc) (*domain.InstallResult, error) {
	logf := func(format string, args ...any) {
		if progress != nil {
			progress(fmt.Sprintf(format, args...))
		}
	}

	absTarget, err := filepath.Abs(opts.TargetPath)
	if err != nil {
		return nil, domain.NewError(domain.ErrKindDevice, "failed to resolve target path", "", err)
	}
	st, err := os.Stat(absTarget)
	if err != nil {
		return nil, domain.NewError(domain.ErrKindDevice, fmt.Sprintf("install target not found: %s", absTarget), "", err)
	}

	if !opts.Device.IsPaired() {
		return nil, domain.NewError(
			domain.ErrKindDevice,
			fmt.Sprintf("device %q is not paired (%s)", opts.Device.Name, opts.Device.PairingState),
			"Connect the device via USB and tap 'Trust This Computer' on the device.",
			nil,
		)
	}

	var (
		appDir      string
		installPath string
	)
	if st.IsDir() && strings.HasSuffix(absTarget, ".app") {
		appDir = absTarget
		installPath = absTarget
	} else {
		tmpDir, mkErr := os.MkdirTemp("", "ipa-signer-deploy-*")
		if mkErr != nil {
			return nil, domain.NewError(domain.ErrKindDevice, "failed to create temporary extraction directory", "", mkErr)
		}
		defer os.RemoveAll(tmpDir)

		logf("Extracting IPA for installation: %s ...", filepath.Base(absTarget))
		extracted, exErr := d.archiver.ExtractIPA(ctx, absTarget, tmpDir)
		if exErr != nil {
			return nil, exErr
		}
		appDir = extracted
		if opts.Device.Backend == "libimobiledevice" {
			installPath = absTarget
		} else {
			installPath = appDir
		}
	}

	info, _, err := d.plists.ReadMap(filepath.Join(appDir, "Info.plist"))
	if err != nil {
		return nil, err
	}
	bundleID, _ := info["CFBundleIdentifier"].(string)

	// Validate embedded.mobileprovision against target device UDID
	embeddedProfile := filepath.Join(appDir, "embedded.mobileprovision")
	if !opts.IgnoreDeviceCheck {
		if pst, pErr := os.Stat(embeddedProfile); pErr == nil && !pst.IsDir() {
			if prof, parseErr := d.provisions.Parse(ctx, embeddedProfile); parseErr == nil {
				if mismatch := CheckDeviceInProfile(opts.Device, prof); mismatch != "" {
					return nil, domain.NewError(
						domain.ErrKindDevice,
						mismatch,
						"Register this UDID in the Apple Developer portal and regenerate the provisioning profile, or pass --ignore-device-check to bypass.",
						nil,
					)
				}
			}
		}
	}

	logf("Installing %s (%s) onto %q (%s, %s) ...",
		filepath.Base(appDir), bundleID, opts.Device.Name, opts.Device.TargetID(), opts.Device.TransportLabel(),
	)

	installedURL, err := d.devices.InstallApp(ctx, installPath, opts.Device, opts.Timeout)
	if err != nil {
		return nil, err
	}
	logf("Installed onto %q successfully", opts.Device.Name)

	res := &domain.InstallResult{
		Device:       opts.Device,
		AppName:      filepath.Base(appDir),
		BundleID:     bundleID,
		InstalledURL: installedURL,
	}

	if opts.Launch {
		if bundleID == "" {
			return nil, domain.NewError(domain.ErrKindDevice, "missing CFBundleIdentifier in Info.plist; cannot launch app", "", nil)
		}
		logf("Launching %s on %q ...", bundleID, opts.Device.Name)
		pid, launchErr := d.devices.LaunchApp(ctx, bundleID, opts.Device, 30*time.Second)
		if launchErr != nil {
			return nil, launchErr
		}
		res.Launched = true
		res.PID = pid
		if pid != nil {
			logf("Launched %s (PID %d)", bundleID, *pid)
		} else {
			logf("Launched %s", bundleID)
		}
	}

	return res, nil
}
