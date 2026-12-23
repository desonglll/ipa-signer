package service

import (
	"fmt"
	"strings"

	"github.com/desonglll/ipa-signer/internal/domain"
)

// SelectIdentity resolves a single SigningIdentity from a list based on SHA-1 or name query.
func SelectIdentity(identities []domain.SigningIdentity, query string, allowUntrusted bool) (domain.SigningIdentity, error) {
	candidates := make([]domain.SigningIdentity, 0, len(identities))
	for _, id := range identities {
		if allowUntrusted || id.Valid {
			candidates = append(candidates, id)
		}
	}

	q := strings.TrimSpace(query)
	if q != "" {
		qUpper := strings.ToUpper(q)

		// 1. Exact SHA-1 match
		var exactSHA []domain.SigningIdentity
		for _, c := range candidates {
			if strings.ToUpper(c.SHA1) == qUpper {
				exactSHA = append(exactSHA, c)
			}
		}
		if len(exactSHA) == 1 {
			return exactSHA[0], nil
		}

		// 2. Exact name match
		var exactName []domain.SigningIdentity
		for _, c := range candidates {
			if c.Name == q {
				exactName = append(exactName, c)
			}
		}
		if len(exactName) == 1 {
			return exactName[0], nil
		}

		// 3. Substring name match or SHA-1 prefix match
		var partial []domain.SigningIdentity
		for _, c := range candidates {
			if strings.Contains(strings.ToUpper(c.Name), qUpper) || strings.HasPrefix(strings.ToUpper(c.SHA1), qUpper) {
				partial = append(partial, c)
			}
		}
		if len(partial) == 1 {
			return partial[0], nil
		}
		if len(partial) > 1 {
			var lines []string
			for _, c := range partial {
				lines = append(lines, fmt.Sprintf("  - %s  %q", c.SHA1, c.Name))
			}
			return domain.SigningIdentity{}, domain.NewError(
				domain.ErrKindKeychain,
				fmt.Sprintf("multiple signing identities matched:\n%s", strings.Join(lines, "\n")),
				"Pass the full 40-character SHA-1 fingerprint to --identity.",
				nil,
			)
		}

		// Check if an untrusted/expired identity matched to give a precise hint
		if !allowUntrusted {
			var invalidMatches []string
			for _, id := range identities {
				if !id.Valid && (strings.ToUpper(id.SHA1) == qUpper ||
					strings.Contains(strings.ToUpper(id.Name), qUpper) ||
					strings.HasPrefix(strings.ToUpper(id.SHA1), qUpper)) {
					invalidMatches = append(invalidMatches, fmt.Sprintf("%q (%s)", id.Name, id.StatusReason))
				}
			}
			if len(invalidMatches) > 0 {
				return domain.SigningIdentity{}, domain.NewError(
					domain.ErrKindKeychain,
					fmt.Sprintf("matched identity failed trust evaluation: %s", strings.Join(invalidMatches, ", ")),
					"Check certificate expiration and Apple WWDR intermediate certificates, or pass --allow-untrusted for self-signed test certificates.",
					nil,
				)
			}
		}

		return domain.SigningIdentity{}, domain.NewError(
			domain.ErrKindKeychain,
			fmt.Sprintf("no valid signing identity matched %q", query),
			"Run `ipa-signer identities` to list available signing identities.",
			nil,
		)
	}

	// No query specified (typical when signing with a single-cert .p12)
	if len(candidates) == 1 {
		return candidates[0], nil
	}
	if len(candidates) > 1 {
		var lines []string
		for _, c := range candidates {
			lines = append(lines, fmt.Sprintf("  - %s  %q", c.SHA1, c.Name))
		}
		return domain.SigningIdentity{}, domain.NewError(
			domain.ErrKindKeychain,
			fmt.Sprintf("multiple signing identities found:\n%s", strings.Join(lines, "\n")),
			"Specify one using --identity <name-or-sha1>.",
			nil,
		)
	}

	if len(identities) > 0 && !allowUntrusted {
		var lines []string
		for _, id := range identities {
			reason := id.StatusReason
			if reason == "" {
				reason = "invalid"
			}
			lines = append(lines, fmt.Sprintf("  - %s  %q (%s)", id.SHA1, id.Name, reason))
		}
		return domain.SigningIdentity{}, domain.NewError(
			domain.ErrKindKeychain,
			fmt.Sprintf("found signing identities, but none passed trust evaluation:\n%s", strings.Join(lines, "\n")),
			"Verify that the certificate is not expired and Apple WWDR intermediate certificates are available. Pass --allow-untrusted for self-signed test certificates.",
			nil,
		)
	}

	return domain.SigningIdentity{}, domain.NewError(
		domain.ErrKindKeychain,
		"no usable code-signing identity found",
		"Install a signing certificate in your Keychain or provide a .p12 file with --p12.",
		nil,
	)
}

// SelectDevice chooses a single iOS device by UDID, CoreDevice UUID, or display name.
func SelectDevice(devices []domain.IOSDevice, query string) (domain.IOSDevice, error) {
	if len(devices) == 0 {
		return domain.IOSDevice{}, domain.NewError(
			domain.ErrKindDevice,
			"no connected or paired iOS devices found",
			"Connect your iPhone/iPad via USB or local network, tap 'Trust This Computer', and enable Settings > Privacy & Security > Developer Mode.",
			nil,
		)
	}

	q := strings.TrimSpace(query)
	if q != "" {
		qLower := strings.ToLower(q)
		for _, d := range devices {
			if (d.UDID != "" && strings.ToLower(d.UDID) == qLower) ||
				strings.ToLower(d.Identifier) == qLower ||
				strings.ToLower(d.Name) == qLower {
				return d, nil
			}
		}

		var matches []domain.IOSDevice
		for _, d := range devices {
			if strings.Contains(strings.ToLower(d.Name), qLower) ||
				(d.UDID != "" && strings.Contains(strings.ToLower(d.UDID), qLower)) ||
				strings.Contains(strings.ToLower(d.Identifier), qLower) {
				matches = append(matches, d)
			}
		}
		if len(matches) == 1 {
			return matches[0], nil
		}
		if len(matches) > 1 {
			var lines []string
			for _, d := range matches {
				lines = append(lines, fmt.Sprintf("  - %s  UDID: %s  (iOS %s)", d.Name, d.TargetID(), d.OSVersion))
			}
			return domain.IOSDevice{}, domain.NewError(
				domain.ErrKindDevice,
				fmt.Sprintf("multiple devices matched %q:\n%s", query, strings.Join(lines, "\n")),
				"Specify the full UDID with --device.",
				nil,
			)
		}
		return domain.IOSDevice{}, domain.NewError(
			domain.ErrKindDevice,
			fmt.Sprintf("no iOS device matched %q", query),
			"Run `ipa-signer devices` to list available devices.",
			nil,
		)
	}

	var paired []domain.IOSDevice
	for _, d := range devices {
		if d.IsPaired() {
			paired = append(paired, d)
		}
	}
	pool := paired
	if len(pool) == 0 {
		pool = devices
	}
	if len(pool) == 1 {
		return pool[0], nil
	}

	var lines []string
	for _, d := range pool {
		lines = append(lines, fmt.Sprintf("  - %s  UDID: %s  (iOS %s, %s)", d.Name, d.TargetID(), d.OSVersion, d.TransportLabel()))
	}
	return domain.IOSDevice{}, domain.NewError(
		domain.ErrKindDevice,
		fmt.Sprintf("multiple iOS devices detected:\n%s", strings.Join(lines, "\n")),
		"Select a target device using --device <udid-or-name>.",
		nil,
	)
}

// CheckDeviceInProfile verifies whether device is allowed to install an app using profile.
func CheckDeviceInProfile(device domain.IOSDevice, profile *domain.ProvisioningProfile) string {
	if profile == nil || profile.ProvisionsAllDevices {
		return ""
	}
	if profile.Type == "App Store" {
		return fmt.Sprintf("profile %q is an App Store profile and cannot be installed directly on devices (use a Development, Ad-Hoc, or Enterprise profile)", profile.Name)
	}
	if len(profile.ProvisionedDevices) > 0 && device.UDID != "" {
		if !profile.ContainsDeviceUDID(device.UDID) {
			return fmt.Sprintf(
				"device %q (UDID: %s) is not listed in provisioning profile %q (%d provisioned device(s))",
				device.Name, device.UDID, profile.Name, len(profile.ProvisionedDevices),
			)
		}
	}
	return ""
}
