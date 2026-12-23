package device

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/desonglll/ipa-signer/internal/domain"
)

// Manager discovers Apple devices and installs/launches apps using Xcode `xcrun devicectl`,
// falling back to `libimobiledevice` (`idevice_id` / `ideviceinstaller`) when devicectl is unavailable.
type Manager struct {
	runner domain.CommandRunner
}

func New(runner domain.CommandRunner) *Manager {
	return &Manager{runner: runner}
}

func (m *Manager) hasDevicectl(ctx context.Context) bool {
	res, err := m.runner.Run(ctx, "", "xcrun", "--find", "devicectl")
	return err == nil && strings.TrimSpace(string(res.Stdout)) != ""
}

func (m *Manager) ListDevices(ctx context.Context, includeAll bool, timeout time.Duration) ([]domain.IOSDevice, error) {
	if timeout <= 0 {
		timeout = 15 * time.Second
	}

	var (
		devices []domain.IOSDevice
		err     error
	)
	if m.hasDevicectl(ctx) {
		devices, err = m.listWithDevicectl(ctx, timeout)
	} else if _, lpErr := m.runner.LookPath("idevice_id"); lpErr == nil {
		devices, err = m.listWithLibimobiledevice(ctx)
	} else {
		return nil, domain.NewError(
			domain.ErrKindDevice,
			"no supported iOS device tool found",
			"Install Xcode 15+ (provides `xcrun devicectl`), or install `libimobiledevice` and `ideviceinstaller` via Homebrew.",
			nil,
		)
	}
	if err != nil {
		return nil, err
	}

	if !includeAll {
		filtered := make([]domain.IOSDevice, 0, len(devices))
		for _, d := range devices {
			if d.IsIOS() {
				filtered = append(filtered, d)
			}
		}
		devices = filtered
	}

	sort.Slice(devices, func(i, j int) bool {
		a, b := devices[i], devices[j]
		if a.IsPaired() != b.IsPaired() {
			return a.IsPaired()
		}
		aWired := strings.EqualFold(a.TransportType, "wired")
		bWired := strings.EqualFold(b.TransportType, "wired")
		if aWired != bWired {
			return aWired
		}
		aConn := strings.EqualFold(a.ConnectionState, "connected")
		bConn := strings.EqualFold(b.ConnectionState, "connected")
		if aConn != bConn {
			return aConn
		}
		return strings.ToLower(a.Name) < strings.ToLower(b.Name)
	})
	return devices, nil
}

func (m *Manager) listWithDevicectl(ctx context.Context, timeout time.Duration) ([]domain.IOSDevice, error) {
	tmpDir, err := os.MkdirTemp("", "ipa-signer-dev-*")
	if err != nil {
		return nil, domain.NewError(domain.ErrKindDevice, "failed to create temporary directory", "", err)
	}
	defer os.RemoveAll(tmpDir)

	jsonOut := filepath.Join(tmpDir, "devices.json")
	secs := strconv.Itoa(maxInt(1, int(timeout.Seconds())))
	res, err := m.runner.Run(
		ctx, "", "xcrun", "devicectl", "list", "devices",
		"--quiet", "--timeout", secs, "--json-output", jsonOut,
	)
	if err != nil {
		detail := extractDevicectlError(jsonOut, string(res.Stderr)+"\n"+string(res.Stdout))
		return nil, domain.NewError(domain.ErrKindDevice, fmt.Sprintf("failed to list iOS devices: %s", detail), "", err)
	}
	raw, err := os.ReadFile(jsonOut)
	if err != nil {
		return nil, domain.NewError(domain.ErrKindDevice, "failed to read devicectl device list output", "", err)
	}
	return ParseDevicectlDevicesJSON(raw)
}

func (m *Manager) listWithLibimobiledevice(ctx context.Context) ([]domain.IOSDevice, error) {
	res, err := m.runner.Run(ctx, "", "idevice_id", "-l")
	if err != nil {
		return nil, domain.NewError(
			domain.ErrKindDevice,
			fmt.Sprintf("idevice_id failed: %s", strings.TrimSpace(string(res.Stderr))),
			"",
			err,
		)
	}

	_, hasInfo := m.runner.LookPath("ideviceinfo")
	seen := make(map[string]struct{})
	var devices []domain.IOSDevice

	for _, line := range strings.Split(string(res.Stdout), "\n") {
		udid := strings.TrimSpace(line)
		if udid == "" {
			continue
		}
		if _, dup := seen[udid]; dup {
			continue
		}
		seen[udid] = struct{}{}

		info := map[string]string{}
		if hasInfo == nil {
			if ires, ierr := m.runner.Run(ctx, "", "ideviceinfo", "-u", udid); ierr == nil {
				for _, il := range strings.Split(string(ires.Stdout), "\n") {
					if k, v, ok := strings.Cut(il, ":"); ok {
						info[strings.TrimSpace(k)] = strings.TrimSpace(v)
					}
				}
			}
		}

		name := info["DeviceName"]
		if name == "" {
			name = udid
		}
		family := info["DeviceClass"]
		if family == "" {
			family = "iPhone"
		}
		devices = append(devices, domain.IOSDevice{
			Identifier:      udid,
			UDID:            udid,
			Name:            name,
			Model:           info["ProductType"],
			ProductFamily:   family,
			Platform:        "iOS",
			OSVersion:       info["ProductVersion"],
			OSBuild:         info["BuildVersion"],
			TransportType:   "wired",
			PairingState:    "paired",
			ConnectionState: "connected",
			BootState:       "booted",
			Backend:         "libimobiledevice",
		})
	}
	return devices, nil
}

func (m *Manager) InstallApp(ctx context.Context, appOrIPA string, device domain.IOSDevice, timeout time.Duration) (string, error) {
	if timeout <= 0 {
		timeout = 180 * time.Second
	}

	if device.Backend == "libimobiledevice" {
		if _, err := m.runner.LookPath("ideviceinstaller"); err != nil {
			return "", domain.NewError(
				domain.ErrKindDevice,
				"ideviceinstaller is not installed",
				"Install Xcode 15+ or run `brew install ideviceinstaller`.",
				err,
			)
		}
		res, err := m.runner.Run(ctx, "", "ideviceinstaller", "-u", device.TargetID(), "-i", appOrIPA)
		if err != nil {
			detail := strings.TrimSpace(string(res.Stderr))
			if detail == "" {
				detail = strings.TrimSpace(string(res.Stdout))
			}
			return "", domain.NewError(domain.ErrKindDevice, fmt.Sprintf("failed to install onto device %q: %s", device.Name, detail), "", err)
		}
		return "", nil
	}

	tmpDir, err := os.MkdirTemp("", "ipa-signer-inst-*")
	if err != nil {
		return "", domain.NewError(domain.ErrKindDevice, "failed to create temporary directory", "", err)
	}
	defer os.RemoveAll(tmpDir)

	jsonOut := filepath.Join(tmpDir, "install.json")
	secs := strconv.Itoa(maxInt(10, int(timeout.Seconds())))
	res, err := m.runner.Run(
		ctx, "", "xcrun", "devicectl", "device", "install", "app",
		"--device", device.TargetID(),
		"--timeout", secs,
		"--json-output", jsonOut,
		appOrIPA,
	)
	if err != nil {
		detail := extractDevicectlError(jsonOut, string(res.Stderr)+"\n"+string(res.Stdout))
		suggestion := diagnoseInstallSuggestion(detail)
		return "", domain.NewError(
			domain.ErrKindDevice,
			fmt.Sprintf("failed to install onto device %q: %s", device.Name, detail),
			suggestion,
			err,
		)
	}

	var parsed struct {
		Result struct {
			InstalledApplications []struct {
				InstallationURL string `json:"installationURL"`
			} `json:"installedApplications"`
		} `json:"result"`
	}
	if raw, rerr := os.ReadFile(jsonOut); rerr == nil && json.Unmarshal(raw, &parsed) == nil {
		if len(parsed.Result.InstalledApplications) > 0 {
			return parsed.Result.InstalledApplications[0].InstallationURL, nil
		}
	}
	return "", nil
}

func (m *Manager) LaunchApp(ctx context.Context, bundleID string, device domain.IOSDevice, timeout time.Duration) (*int, error) {
	if device.Backend != "devicectl" {
		return nil, domain.NewError(domain.ErrKindDevice, "launching apps (--launch) requires Xcode devicectl", "", nil)
	}
	if timeout <= 0 {
		timeout = 30 * time.Second
	}

	tmpDir, err := os.MkdirTemp("", "ipa-signer-launch-*")
	if err != nil {
		return nil, domain.NewError(domain.ErrKindDevice, "failed to create temporary directory", "", err)
	}
	defer os.RemoveAll(tmpDir)

	jsonOut := filepath.Join(tmpDir, "launch.json")
	secs := strconv.Itoa(maxInt(5, int(timeout.Seconds())))
	res, err := m.runner.Run(
		ctx, "", "xcrun", "devicectl", "device", "process", "launch",
		"--device", device.TargetID(),
		"--timeout", secs,
		"--json-output", jsonOut,
		bundleID,
	)
	if err != nil {
		detail := extractDevicectlError(jsonOut, string(res.Stderr)+"\n"+string(res.Stdout))
		return nil, domain.NewError(
			domain.ErrKindDevice,
			fmt.Sprintf("app installed, but failed to launch %q: %s", bundleID, detail),
			"Ensure the device is unlocked and the developer certificate is trusted under Settings > General > VPN & Device Management.",
			err,
		)
	}

	var parsed struct {
		Result struct {
			Process struct {
				ProcessIdentifier *int `json:"processIdentifier"`
			} `json:"process"`
		} `json:"result"`
	}
	if raw, rerr := os.ReadFile(jsonOut); rerr == nil && json.Unmarshal(raw, &parsed) == nil {
		return parsed.Result.Process.ProcessIdentifier, nil
	}
	return nil, nil
}

// ParseDevicectlDevicesJSON decodes both Xcode 15/16 legacy fields and Xcode 17+/26+ `properties`.
func ParseDevicectlDevicesJSON(raw []byte) ([]domain.IOSDevice, error) {
	var payload struct {
		Result struct {
			Devices []map[string]any `json:"devices"`
		} `json:"result"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return nil, domain.NewError(domain.ErrKindDevice, "failed to parse devicectl JSON output", "", err)
	}

	devices := make([]domain.IOSDevice, 0, len(payload.Result.Devices))
	for _, item := range payload.Result.Devices {
		devices = append(devices, parseDeviceEntry(item))
	}
	return devices, nil
}

func parseDeviceEntry(raw map[string]any) domain.IOSDevice {
	props := asMap(raw["properties"])
	hw := asMap(props["hardware"])
	sw := asMap(props["software"])
	conn := asMap(props["connection"])
	state := asMap(props["state"])

	legHW := asMap(raw["hardwareProperties"])
	legDev := asMap(raw["deviceProperties"])
	legConn := asMap(raw["connectionProperties"])

	identifier := asString(raw["identifier"])
	udid := firstNonEmpty(asString(hw["udid"]), asString(legHW["udid"]))
	name := firstNonEmpty(asString(state["name"]), asString(legDev["name"]), udid, identifier, "Unknown Device")
	model := firstNonEmpty(asString(hw["productType"]), asString(legHW["productType"]))
	family := firstNonEmpty(
		asString(hw["productFamily"]),
		asString(hw["deviceType"]),
		asString(legHW["productFamily"]),
		asString(legHW["deviceType"]),
	)
	platform := firstNonEmpty(
		asString(hw["osPlatform"]),
		asString(hw["platform"]),
		asString(legHW["osPlatform"]),
		asString(legHW["platform"]),
	)

	osVersion := firstNonEmpty(
		asString(asMap(sw["osVersionNumber"])["stringValue"]),
		asString(sw["osVersionNumber"]),
		asString(legDev["osVersionNumber"]),
	)
	osBuild := firstNonEmpty(
		asString(asMap(sw["osBuildUpdate"])["name"]),
		asString(sw["osBuildUpdate"]),
		asString(legDev["osBuildUpdate"]),
	)

	transport := firstNonEmpty(asString(conn["transportType"]), asString(legConn["transportType"]))
	pairing := firstNonEmpty(asString(conn["pairingState"]), asString(legConn["pairingState"]))
	connState := firstNonEmpty(asString(conn["state"]), asString(legConn["tunnelState"]))
	bootState := firstNonEmpty(asString(state["bootState"]), asString(legDev["bootState"]))

	return domain.IOSDevice{
		Identifier:      identifier,
		UDID:            udid,
		Name:            name,
		Model:           model,
		ProductFamily:   family,
		Platform:        platform,
		OSVersion:       osVersion,
		OSBuild:         osBuild,
		TransportType:   transport,
		PairingState:    pairing,
		ConnectionState: connState,
		BootState:       bootState,
		Backend:         "devicectl",
	}
}

func extractDevicectlError(jsonPath string, fallback string) string {
	raw, err := os.ReadFile(jsonPath)
	if err == nil {
		var doc map[string]any
		if json.Unmarshal(raw, &doc) == nil {
			if errObj := asMap(doc["error"]); errObj != nil {
				var parts []string
				collectUserInfo(asMap(errObj["userInfo"]), &parts)
				if len(parts) > 0 {
					return strings.Join(parts, " | ")
				}
			}
		}
	}
	trimmed := strings.TrimSpace(fallback)
	if trimmed != "" {
		return trimmed
	}
	return "unknown error"
}

func collectUserInfo(ui map[string]any, parts *[]string) {
	if ui == nil {
		return
	}
	for _, key := range []string{"NSLocalizedDescription", "NSLocalizedFailureReason", "NSLocalizedRecoverySuggestion"} {
		val := extractLocalizedString(ui[key])
		if val != "" && !containsString(*parts, val) {
			*parts = append(*parts, val)
		}
	}
	if under := asMap(ui["NSUnderlyingError"]); under != nil {
		if nested := asMap(under["error"]); nested != nil {
			collectUserInfo(asMap(nested["userInfo"]), parts)
		} else {
			collectUserInfo(asMap(under["userInfo"]), parts)
		}
	}
}

func extractLocalizedString(v any) string {
	if s, ok := v.(string); ok {
		return strings.TrimSpace(s)
	}
	if m := asMap(v); m != nil {
		return strings.TrimSpace(asString(m["string"]))
	}
	return ""
}

func diagnoseInstallSuggestion(detail string) string {
	lower := strings.ToLower(detail)
	switch {
	case strings.Contains(lower, "does not match installed application's application-identifier"):
		return "The installed app on the device has a different application-identifier entitlement (for example, TEAM.* vs TEAM.bundle.id). Re-sign with --preserve-wildcard-app-id to upgrade in place, or uninstall the existing app on the device first."
	case strings.Contains(lower, "developer disk image"):
		return "Unlock the iOS device, connect via USB cable, ensure Settings > Privacy & Security > Developer Mode is enabled, and optionally reboot the device or prepare it in Xcode > Window > Devices and Simulators."
	case strings.Contains(lower, "locked"):
		return "The target device is locked. Unlock the screen and try again."
	case strings.Contains(lower, "provisioning profile") || strings.Contains(lower, "applicationverificationfailed"):
		return "iOS rejected the signature or provisioning profile. Verify the profile is unexpired, includes this device's UDID, and matches the signing certificate."
	default:
		return ""
	}
}

func asMap(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}

func asString(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func containsString(slice []string, item string) bool {
	for _, s := range slice {
		if s == item {
			return true
		}
	}
	return false
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
