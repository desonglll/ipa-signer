package provision

import (
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"howett.net/plist"

	"github.com/desonglll/ipa-signer/internal/domain"
)

// Parser decodes CMS-signed Apple .mobileprovision files.
type Parser struct {
	runner domain.CommandRunner
}

func New(runner domain.CommandRunner) *Parser {
	return &Parser{runner: runner}
}

type rawProfile struct {
	Name                        string         `plist:"Name"`
	UUID                        string         `plist:"UUID"`
	AppIDName                   string         `plist:"AppIDName"`
	TeamName                    string         `plist:"TeamName"`
	TeamIdentifier              []string       `plist:"TeamIdentifier"`
	ApplicationIdentifierPrefix []string       `plist:"ApplicationIdentifierPrefix"`
	CreationDate                *time.Time     `plist:"CreationDate"`
	ExpirationDate              *time.Time     `plist:"ExpirationDate"`
	Entitlements                map[string]any `plist:"Entitlements"`
	ProvisionedDevices          []string       `plist:"ProvisionedDevices"`
	ProvisionsAllDevices        bool           `plist:"ProvisionsAllDevices"`
	DeveloperCertificates       [][]byte       `plist:"DeveloperCertificates"`
}

func (p *Parser) Parse(ctx context.Context, path string) (*domain.ProvisioningProfile, error) {
	absPath, err := filepath.Abs(path)
	if err != nil {
		return nil, domain.NewError(domain.ErrKindProvision, "failed to resolve provisioning profile path", "", err)
	}
	st, err := os.Stat(absPath)
	if err != nil || st.IsDir() {
		return nil, domain.NewError(domain.ErrKindProvision, fmt.Sprintf("provisioning profile not found: %s", absPath), "", err)
	}

	xmlBytes, err := p.decodeCMS(ctx, absPath)
	if err != nil {
		return nil, err
	}

	var raw rawProfile
	if _, err := plist.Unmarshal(xmlBytes, &raw); err != nil {
		return nil, domain.NewError(domain.ErrKindProvision, "failed to parse provisioning profile plist payload", "", err)
	}

	if raw.Entitlements == nil {
		raw.Entitlements = map[string]any{}
	}

	appID, _ := raw.Entitlements["application-identifier"].(string)
	var bundlePattern string
	if _, after, ok := strings.Cut(appID, "."); ok {
		bundlePattern = after
	}

	profileType := resolveProfileType(raw.ProvisionsAllDevices, raw.ProvisionedDevices, raw.Entitlements)

	var isExpired bool
	var daysLeft *int
	if raw.ExpirationDate != nil {
		now := time.Now().UTC()
		exp := raw.ExpirationDate.UTC()
		isExpired = !exp.After(now)
		days := int(exp.Sub(now).Hours() / 24)
		daysLeft = &days
	}

	certs := make([]domain.ProfileCertificate, 0, len(raw.DeveloperCertificates))
	for _, der := range raw.DeveloperCertificates {
		certs = append(certs, inspectDERCert(der))
	}

	return &domain.ProvisioningProfile{
		Path:                 absPath,
		Name:                 raw.Name,
		UUID:                 raw.UUID,
		Type:                 profileType,
		AppIDName:            raw.AppIDName,
		TeamName:             raw.TeamName,
		TeamIDs:              raw.TeamIdentifier,
		AppIDPrefixes:        raw.ApplicationIdentifierPrefix,
		ApplicationID:        appID,
		BundleIDPattern:      bundlePattern,
		IsWildcard:           strings.Contains(bundlePattern, "*"),
		CreationDate:         raw.CreationDate,
		ExpirationDate:       raw.ExpirationDate,
		IsExpired:            isExpired,
		DaysUntilExpiration:  daysLeft,
		ProvisionedDevices:   raw.ProvisionedDevices,
		ProvisionedCount:     len(raw.ProvisionedDevices),
		ProvisionsAllDevices: raw.ProvisionsAllDevices,
		Certificates:         certs,
		Entitlements:         raw.Entitlements,
	}, nil
}

func (p *Parser) decodeCMS(ctx context.Context, profilePath string) ([]byte, error) {
	res, err := p.runner.Run(ctx, "", "security", "cms", "-D", "-i", profilePath)
	if err == nil && len(res.Stdout) > 0 {
		return res.Stdout, nil
	}

	// Fallback: locate embedded XML plist directly
	raw, readErr := os.ReadFile(profilePath)
	if readErr == nil {
		start := bytes.Index(raw, []byte("<?xml"))
		end := bytes.Index(raw, []byte("</plist>"))
		if start >= 0 && end > start {
			return raw[start : end+len("</plist>")], nil
		}
	}

	detail := strings.TrimSpace(string(res.Stderr))
	if detail == "" && err != nil {
		detail = err.Error()
	}
	return nil, domain.NewError(
		domain.ErrKindProvision,
		fmt.Sprintf("failed to decode provisioning profile %s: %s", profilePath, detail),
		"Verify that the file is a valid Apple .mobileprovision profile.",
		err,
	)
}

func resolveProfileType(allDevices bool, devices []string, entitlements map[string]any) string {
	if allDevices {
		return "Enterprise"
	}
	getTaskAllow, _ := entitlements["get-task-allow"].(bool)
	if len(devices) > 0 {
		if getTaskAllow {
			return "Development"
		}
		return "Ad-Hoc"
	}
	return "App Store"
}

func inspectDERCert(der []byte) domain.ProfileCertificate {
	sum := sha1.Sum(der)
	certInfo := domain.ProfileCertificate{
		SHA1: strings.ToUpper(hex.EncodeToString(sum[:])),
	}
	if parsed, err := x509.ParseCertificate(der); err == nil {
		certInfo.Subject = parsed.Subject.String()
		certInfo.NotAfter = parsed.NotAfter.UTC().Format(time.RFC3339)
	}
	return certInfo
}
