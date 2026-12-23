package domain

import (
	"path"
	"strings"
	"time"
)

// SigningIdentity represents a macOS Keychain or .p12 code-signing identity.
type SigningIdentity struct {
	SHA1         string `json:"sha1"`
	Name         string `json:"name"`
	Valid        bool   `json:"valid"`
	StatusReason string `json:"status_reason,omitempty"`
}

// ProfileCertificate represents a developer certificate embedded inside a .mobileprovision file.
type ProfileCertificate struct {
	SHA1     string `json:"sha1"`
	Subject  string `json:"subject,omitempty"`
	NotAfter string `json:"not_after,omitempty"`
}

// ProvisioningProfile is the parsed representation of an Apple .mobileprovision file.
type ProvisioningProfile struct {
	Path                 string               `json:"path,omitempty"`
	Name                 string               `json:"name"`
	UUID                 string               `json:"uuid"`
	Type                 string               `json:"type"`
	AppIDName            string               `json:"app_id_name,omitempty"`
	TeamName             string               `json:"team_name,omitempty"`
	TeamIDs              []string             `json:"team_ids"`
	AppIDPrefixes        []string             `json:"app_id_prefixes,omitempty"`
	ApplicationID        string               `json:"application_identifier,omitempty"`
	BundleIDPattern      string               `json:"bundle_id_pattern,omitempty"`
	IsWildcard           bool                 `json:"is_wildcard"`
	CreationDate         *time.Time           `json:"creation_date,omitempty"`
	ExpirationDate       *time.Time           `json:"expiration_date,omitempty"`
	IsExpired            bool                 `json:"is_expired"`
	DaysUntilExpiration  *int                 `json:"days_until_expiration,omitempty"`
	ProvisionedDevices   []string             `json:"provisioned_devices,omitempty"`
	ProvisionedCount     int                  `json:"provisioned_devices_count"`
	ProvisionsAllDevices bool                 `json:"provisions_all_devices"`
	Certificates         []ProfileCertificate `json:"certificates"`
	Entitlements         map[string]any       `json:"entitlements"`
}

// AppIDPrefix returns the Team/AppID prefix (e.g., "623U3R43VS").
func (p *ProvisioningProfile) AppIDPrefix() string {
	if len(p.AppIDPrefixes) > 0 && p.AppIDPrefixes[0] != "" {
		return p.AppIDPrefixes[0]
	}
	if prefix, _, ok := strings.Cut(p.ApplicationID, "."); ok {
		return prefix
	}
	if len(p.TeamIDs) > 0 {
		return p.TeamIDs[0]
	}
	return ""
}

// MatchesBundleID checks whether bundleID satisfies the profile's BundleIDPattern.
func (p *ProvisioningProfile) MatchesBundleID(bundleID string) bool {
	if p.BundleIDPattern == "" || p.BundleIDPattern == "*" {
		return true
	}
	matched, err := path.Match(p.BundleIDPattern, bundleID)
	if err != nil {
		return false
	}
	return matched
}

// ContainsCertificateSHA1 reports whether sha1 is listed in DeveloperCertificates.
func (p *ProvisioningProfile) ContainsCertificateSHA1(sha1 string) bool {
	target := strings.ToUpper(strings.TrimSpace(sha1))
	for _, c := range p.Certificates {
		if strings.ToUpper(c.SHA1) == target {
			return true
		}
	}
	return false
}

// ContainsDeviceUDID reports whether udid is authorized by this profile.
func (p *ProvisioningProfile) ContainsDeviceUDID(udid string) bool {
	if p.ProvisionsAllDevices {
		return true
	}
	for _, d := range p.ProvisionedDevices {
		if strings.EqualFold(d, udid) {
			return true
		}
	}
	return false
}

// ResolvedEntitlements clones the profile's entitlements and resolves wildcard application-identifier
// unless preserveWildcard is true.
func (p *ProvisioningProfile) ResolvedEntitlements(bundleID string, preserveWildcard bool) map[string]any {
	out := make(map[string]any, len(p.Entitlements))
	for k, v := range p.Entitlements {
		out[k] = v
	}
	if preserveWildcard && p.IsWildcard {
		return out
	}
	if prefix := p.AppIDPrefix(); prefix != "" && bundleID != "" {
		out["application-identifier"] = prefix + "." + bundleID
	}
	return out
}

// AppMetadata captures essential fields from Payload/*.app/Info.plist.
type AppMetadata struct {
	AppName            string   `json:"app_name"`
	BundleID           string   `json:"bundle_id,omitempty"`
	DisplayName        string   `json:"display_name,omitempty"`
	BundleName         string   `json:"bundle_name,omitempty"`
	ShortVersion       string   `json:"short_version,omitempty"`
	BuildVersion       string   `json:"build_version,omitempty"`
	Executable         string   `json:"executable,omitempty"`
	MinimumOSVersion   string   `json:"minimum_os_version,omitempty"`
	SupportedPlatforms []string `json:"supported_platforms,omitempty"`
	Plugins            []string `json:"plugins,omitempty"`
	Frameworks         []string `json:"frameworks,omitempty"`
	WatchApps          []string `json:"watch_apps,omitempty"`
}

// CodeSignatureInfo holds parsed `codesign -dvvv` metadata and extracted entitlements.
type CodeSignatureInfo struct {
	Signed         bool           `json:"signed"`
	Identifier     string         `json:"identifier,omitempty"`
	Format         string         `json:"format,omitempty"`
	TeamIdentifier string         `json:"team_identifier,omitempty"`
	CDHash         string         `json:"cdhash,omitempty"`
	SignatureSize  string         `json:"signature_size,omitempty"`
	SignedTime     string         `json:"signed_time,omitempty"`
	Timestamp      string         `json:"timestamp,omitempty"`
	Authorities    []string       `json:"authorities,omitempty"`
	LeafCertSHA1   string         `json:"leaf_cert_sha1,omitempty"`
	Entitlements   map[string]any `json:"entitlements,omitempty"`
	RawError       string         `json:"raw_error,omitempty"`
}

// InspectionReport aggregates metadata, signature, and embedded profile for an IPA or .app.
type InspectionReport struct {
	Target              string               `json:"target"`
	App                 AppMetadata          `json:"app"`
	Signature           CodeSignatureInfo    `json:"signature"`
	ProvisioningProfile *ProvisioningProfile `json:"provisioning_profile"`
	ProfileError        string               `json:"profile_error,omitempty"`
}

// CheckStatus represents pass, warn, or fail for a single verification rule.
type CheckStatus string

const (
	CheckPass CheckStatus = "pass"
	CheckWarn CheckStatus = "warn"
	CheckFail CheckStatus = "fail"
)

// CheckResult is one line item in a VerificationReport.
type CheckResult struct {
	Name    string      `json:"name"`
	Status  CheckStatus `json:"status"`
	Message string      `json:"message"`
}

// VerificationReport is the structured output of `ipa-signer verify`.
type VerificationReport struct {
	Target     string            `json:"target"`
	OK         bool              `json:"ok"`
	Checks     []CheckResult     `json:"checks"`
	Inspection *InspectionReport `json:"-"`
}

// IOSDevice models a connected or paired Apple device discovered via devicectl / libimobiledevice.
type IOSDevice struct {
	Identifier      string `json:"identifier"`
	UDID            string `json:"udid,omitempty"`
	Name            string `json:"name"`
	Model           string `json:"model,omitempty"`
	ProductFamily   string `json:"product_family,omitempty"`
	Platform        string `json:"platform,omitempty"`
	OSVersion       string `json:"os_version,omitempty"`
	OSBuild         string `json:"os_build,omitempty"`
	TransportType   string `json:"transport_type,omitempty"`
	PairingState    string `json:"pairing_state,omitempty"`
	ConnectionState string `json:"connection_state,omitempty"`
	BootState       string `json:"boot_state,omitempty"`
	Backend         string `json:"backend"`
}

func (d IOSDevice) TargetID() string {
	if d.UDID != "" {
		return d.UDID
	}
	return d.Identifier
}

func (d IOSDevice) IsIOS() bool {
	switch strings.ToLower(d.Platform) {
	case "ios", "ipados":
		return true
	}
	switch strings.ToLower(d.ProductFamily) {
	case "iphone", "ipad", "ipod":
		return true
	}
	return false
}

func (d IOSDevice) IsPaired() bool {
	if d.PairingState == "" {
		return true
	}
	return strings.EqualFold(d.PairingState, "paired")
}

func (d IOSDevice) TransportLabel() string {
	switch strings.ToLower(d.TransportType) {
	case "wired":
		return "USB"
	case "localnetwork":
		return "Wi-Fi"
	case "":
		return "-"
	default:
		return d.TransportType
	}
}

// PlistChange records an Info.plist modification.
type PlistChange struct {
	Field    string `json:"field"`
	OldValue string `json:"old_value,omitempty"`
	NewValue string `json:"new_value"`
}

// NestedBundleChange records a synchronized child PlugIn/Watch Bundle ID rewrite.
type NestedBundleChange struct {
	RelativePath string `json:"relative_path"`
	OldBundleID  string `json:"old_bundle_id"`
	NewBundleID  string `json:"new_bundle_id"`
}

// SignOptions configures a complete IPA signing (+ optional install) operation.
type SignOptions struct {
	InputIPA              string
	OutputIPA             string
	ProfilePath           string
	IdentityQuery         string
	P12Path               string
	P12Password           string
	BundleID              string
	DisplayName           string
	ShortVersion          string
	BuildVersion          string
	EntitlementsPath      string
	ExtensionProfiles     map[string]string
	RemovePlugins         bool
	RemoveWatch           bool
	AllowUntrusted        bool
	IgnoreProfileChecks   bool
	PreserveWildcardAppID bool
	Timestamp             string // "none" or "auto"
	VerifyAfterSign       bool
	InstallAfterSign      bool
	DeviceQuery           string
	LaunchAfterInstall    bool
	InstallTimeout        time.Duration
	Verbose               bool
}

// SignResult summarizes a completed signing (and optional install) run.
type SignResult struct {
	OutputIPA          string               `json:"output_ipa"`
	AppName            string               `json:"app_name"`
	IdentityName       string               `json:"identity_name"`
	IdentitySHA1       string               `json:"identity_sha1"`
	BundleID           string               `json:"bundle_id,omitempty"`
	ProfileName        string               `json:"profile_name,omitempty"`
	SignedComponents   []string             `json:"signed_components"`
	PlistChanges       []PlistChange        `json:"plist_changes,omitempty"`
	NestedBundleChange []NestedBundleChange `json:"nested_bundle_id_changes,omitempty"`
	Verified           bool                 `json:"verified"`
	Install            *InstallResult       `json:"install,omitempty"`
}

// InstallResult summarizes an app deployment onto an iOS device.
type InstallResult struct {
	Device       IOSDevice `json:"device"`
	AppName      string    `json:"app_name"`
	BundleID     string    `json:"bundle_id,omitempty"`
	InstalledURL string    `json:"installed_url,omitempty"`
	Launched     bool      `json:"launched"`
	PID          *int      `json:"pid,omitempty"`
}

// ProgressFunc receives human-readable progress messages from services.
type ProgressFunc func(msg string)
