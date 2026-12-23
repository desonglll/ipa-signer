package service

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/desonglll/ipa-signer/internal/domain"
)

// InspectService provides inspection and multi-rule verification of .ipa, .app, and .mobileprovision files.
type InspectService struct {
	archiver   domain.ArchiveManager
	plists     domain.PlistEditor
	provisions domain.ProvisionParser
	codeSigner domain.CodeSigner
}

func NewInspectService(
	archiver domain.ArchiveManager,
	plists domain.PlistEditor,
	provisions domain.ProvisionParser,
	codeSigner domain.CodeSigner,
) *InspectService {
	return &InspectService{
		archiver:   archiver,
		plists:     plists,
		provisions: provisions,
		codeSigner: codeSigner,
	}
}

func (s *InspectService) InspectProfile(ctx context.Context, profilePath string) (*domain.ProvisioningProfile, error) {
	return s.provisions.Parse(ctx, profilePath)
}

func (s *InspectService) InspectTarget(ctx context.Context, targetPath string) (*domain.InspectionReport, error) {
	absTarget, err := filepath.Abs(targetPath)
	if err != nil {
		return nil, domain.NewError(domain.ErrKindArchive, "failed to resolve target path", "", err)
	}
	st, err := os.Stat(absTarget)
	if err != nil {
		return nil, domain.NewError(domain.ErrKindArchive, fmt.Sprintf("target path not found: %s", absTarget), "", err)
	}

	if st.IsDir() && strings.HasSuffix(absTarget, ".app") {
		return s.inspectAppDir(ctx, absTarget, absTarget)
	}

	tmpDir, err := os.MkdirTemp("", "ipa-signer-inspect-*")
	if err != nil {
		return nil, domain.NewError(domain.ErrKindArchive, "failed to create temporary directory", "", err)
	}
	defer os.RemoveAll(tmpDir)

	appDir, err := s.archiver.ExtractIPA(ctx, absTarget, tmpDir)
	if err != nil {
		return nil, err
	}
	return s.inspectAppDir(ctx, appDir, absTarget)
}

func (s *InspectService) VerifyTarget(ctx context.Context, targetPath string) (*domain.VerificationReport, error) {
	absTarget, err := filepath.Abs(targetPath)
	if err != nil {
		return nil, domain.NewError(domain.ErrKindArchive, "failed to resolve target path", "", err)
	}

	var checks []domain.CheckResult
	st, err := os.Stat(absTarget)
	if err != nil {
		checks = append(checks, domain.CheckResult{
			Name:    "target_exists",
			Status:  domain.CheckFail,
			Message: fmt.Sprintf("target path not found: %s", absTarget),
		})
		return &domain.VerificationReport{Target: absTarget, OK: false, Checks: checks}, nil
	}

	var appDir string
	if st.IsDir() && strings.HasSuffix(absTarget, ".app") {
		appDir = absTarget
	} else {
		tmpDir, mkErr := os.MkdirTemp("", "ipa-signer-verify-*")
		if mkErr != nil {
			return nil, domain.NewError(domain.ErrKindArchive, "failed to create temporary directory", "", mkErr)
		}
		defer os.RemoveAll(tmpDir)

		extracted, exErr := s.archiver.ExtractIPA(ctx, absTarget, tmpDir)
		if exErr != nil {
			checks = append(checks, domain.CheckResult{
				Name:    "ipa_structure",
				Status:  domain.CheckFail,
				Message: exErr.Error(),
			})
			return &domain.VerificationReport{Target: absTarget, OK: false, Checks: checks}, nil
		}
		appDir = extracted
	}

	report, err := s.inspectAppDir(ctx, appDir, absTarget)
	if err != nil {
		checks = append(checks, domain.CheckResult{
			Name:    "bundle_structure",
			Status:  domain.CheckFail,
			Message: err.Error(),
		})
		return &domain.VerificationReport{Target: absTarget, OK: false, Checks: checks}, nil
	}

	// 1. Bundle structure & executable
	if report.App.Executable != "" {
		if exeSt, exeErr := os.Stat(filepath.Join(appDir, report.App.Executable)); exeErr == nil && !exeSt.IsDir() {
			checks = append(checks, domain.CheckResult{
				Name:    "bundle_structure",
				Status:  domain.CheckPass,
				Message: fmt.Sprintf("bundle structure is valid (%s, bundle ID: %s)", report.App.AppName, report.App.BundleID),
			})
		} else {
			checks = append(checks, domain.CheckResult{
				Name:    "bundle_structure",
				Status:  domain.CheckFail,
				Message: fmt.Sprintf("missing main executable CFBundleExecutable=%q", report.App.Executable),
			})
		}
	} else {
		checks = append(checks, domain.CheckResult{
			Name:    "bundle_structure",
			Status:  domain.CheckFail,
			Message: "Info.plist is missing CFBundleExecutable",
		})
	}

	// 2. codesign --verify --deep --strict
	if vErr := s.codeSigner.Verify(ctx, appDir); vErr == nil {
		chain := "ad-hoc"
		if len(report.Signature.Authorities) > 0 {
			chain = strings.Join(report.Signature.Authorities, " -> ")
		}
		checks = append(checks, domain.CheckResult{
			Name:    "codesign_integrity",
			Status:  domain.CheckPass,
			Message: fmt.Sprintf("code signature verified (%s)", chain),
		})
	} else {
		checks = append(checks, domain.CheckResult{
			Name:    "codesign_integrity",
			Status:  domain.CheckFail,
			Message: fmt.Sprintf("codesign verification failed: %s", vErr.Error()),
		})
	}

	// 3. Provisioning profile presence, expiration & consistency
	prof := report.ProvisioningProfile
	if prof == nil {
		if report.ProfileError != "" {
			checks = append(checks, domain.CheckResult{
				Name:    "provisioning_profile",
				Status:  domain.CheckFail,
				Message: fmt.Sprintf("failed to parse embedded.mobileprovision: %s", report.ProfileError),
			})
		} else {
			checks = append(checks, domain.CheckResult{
				Name:    "provisioning_profile",
				Status:  domain.CheckWarn,
				Message: "embedded.mobileprovision is missing (required for installation on physical iOS devices)",
			})
		}
	} else {
		checks = append(checks, domain.CheckResult{
			Name:    "provisioning_profile",
			Status:  domain.CheckPass,
			Message: fmt.Sprintf("embedded profile present: %s (%s)", prof.Name, prof.Type),
		})

		switch {
		case prof.IsExpired:
			checks = append(checks, domain.CheckResult{
				Name:    "profile_expiration",
				Status:  domain.CheckFail,
				Message: fmt.Sprintf("provisioning profile expired on %v", prof.ExpirationDate),
			})
		case prof.DaysUntilExpiration != nil && *prof.DaysUntilExpiration < 30:
			checks = append(checks, domain.CheckResult{
				Name:    "profile_expiration",
				Status:  domain.CheckWarn,
				Message: fmt.Sprintf("provisioning profile expires in %d days", *prof.DaysUntilExpiration),
			})
		case prof.DaysUntilExpiration != nil:
			checks = append(checks, domain.CheckResult{
				Name:    "profile_expiration",
				Status:  domain.CheckPass,
				Message: fmt.Sprintf("provisioning profile is valid (%d days remaining)", *prof.DaysUntilExpiration),
			})
		}

		// 4. Bundle ID match
		if report.App.BundleID != "" && prof.MatchesBundleID(report.App.BundleID) {
			checks = append(checks, domain.CheckResult{
				Name:    "bundle_id_match",
				Status:  domain.CheckPass,
				Message: fmt.Sprintf("bundle ID (%s) matches profile pattern (%s)", report.App.BundleID, prof.BundleIDPattern),
			})
		} else {
			checks = append(checks, domain.CheckResult{
				Name:    "bundle_id_match",
				Status:  domain.CheckFail,
				Message: fmt.Sprintf("bundle ID (%s) does not match profile pattern (%s)", report.App.BundleID, prof.BundleIDPattern),
			})
		}

		// 5. Team ID match
		if report.Signature.TeamIdentifier != "" && len(prof.TeamIDs) > 0 {
			matchedTeam := false
			for _, tid := range prof.TeamIDs {
				if tid == report.Signature.TeamIdentifier {
					matchedTeam = true
					break
				}
			}
			if matchedTeam {
				checks = append(checks, domain.CheckResult{
					Name:    "team_id_match",
					Status:  domain.CheckPass,
					Message: fmt.Sprintf("signing team ID (%s) matches profile", report.Signature.TeamIdentifier),
				})
			} else {
				checks = append(checks, domain.CheckResult{
					Name:    "team_id_match",
					Status:  domain.CheckFail,
					Message: fmt.Sprintf("signing team ID (%s) does not match profile team ID (%s)", report.Signature.TeamIdentifier, strings.Join(prof.TeamIDs, ", ")),
				})
			}
		}

		// 6. Leaf cert match
		if report.Signature.LeafCertSHA1 != "" && len(prof.Certificates) > 0 {
			if prof.ContainsCertificateSHA1(report.Signature.LeafCertSHA1) {
				shortSHA := report.Signature.LeafCertSHA1
				if len(shortSHA) > 12 {
					shortSHA = shortSHA[:12] + "..."
				}
				checks = append(checks, domain.CheckResult{
					Name:    "certificate_match",
					Status:  domain.CheckPass,
					Message: fmt.Sprintf("signing certificate (%s) is authorized by the profile", shortSHA),
				})
			} else {
				checks = append(checks, domain.CheckResult{
					Name:    "certificate_match",
					Status:  domain.CheckFail,
					Message: fmt.Sprintf("signing certificate (%s) is not listed in profile DeveloperCertificates", report.Signature.LeafCertSHA1),
				})
			}
		}
	}

	// 7. Entitlements application-identifier vs Bundle ID
	if sigAppID, ok := report.Signature.Entitlements["application-identifier"].(string); ok && report.App.BundleID != "" {
		if _, entBid, hasDot := strings.Cut(sigAppID, "."); hasDot {
			if entBid == report.App.BundleID || entBid == "*" {
				checks = append(checks, domain.CheckResult{
					Name:    "entitlements_match",
					Status:  domain.CheckPass,
					Message: fmt.Sprintf("entitlements application-identifier (%s) matches bundle ID", sigAppID),
				})
			} else {
				checks = append(checks, domain.CheckResult{
					Name:    "entitlements_match",
					Status:  domain.CheckFail,
					Message: fmt.Sprintf("entitlements application-identifier (%s) does not match Info.plist bundle ID (%s)", sigAppID, report.App.BundleID),
				})
			}
		}
	}

	ok := true
	for _, c := range checks {
		if c.Status == domain.CheckFail {
			ok = false
			break
		}
	}
	return &domain.VerificationReport{
		Target:     absTarget,
		OK:         ok,
		Checks:     checks,
		Inspection: report,
	}, nil
}

func (s *InspectService) inspectAppDir(ctx context.Context, appDir string, targetLabel string) (*domain.InspectionReport, error) {
	infoPath := filepath.Join(appDir, "Info.plist")
	info, _, err := s.plists.ReadMap(infoPath)
	if err != nil {
		return nil, err
	}

	meta := domain.AppMetadata{
		AppName:            filepath.Base(appDir),
		BundleID:           strFromMap(info, "CFBundleIdentifier"),
		DisplayName:        strFromMap(info, "CFBundleDisplayName"),
		BundleName:         strFromMap(info, "CFBundleName"),
		ShortVersion:       strFromMap(info, "CFBundleShortVersionString"),
		BuildVersion:       strFromMap(info, "CFBundleVersion"),
		Executable:         strFromMap(info, "CFBundleExecutable"),
		MinimumOSVersion:   strFromMap(info, "MinimumOSVersion"),
		SupportedPlatforms: strSliceFromMap(info, "CFBundleSupportedPlatforms"),
		Plugins:            listBasenames(filepath.Join(appDir, "PlugIns", "*.appex")),
		Frameworks:         listFrameworks(filepath.Join(appDir, "Frameworks")),
		WatchApps:          listBasenames(filepath.Join(appDir, "Watch", "*.app")),
	}

	sig, err := s.codeSigner.Inspect(ctx, appDir)
	if err != nil {
		return nil, err
	}

	var profile *domain.ProvisioningProfile
	var profErr string
	embeddedPath := filepath.Join(appDir, "embedded.mobileprovision")
	if st, statErr := os.Stat(embeddedPath); statErr == nil && !st.IsDir() {
		p, parseErr := s.provisions.Parse(ctx, embeddedPath)
		if parseErr != nil {
			profErr = parseErr.Error()
		} else {
			profile = p
		}
	}

	return &domain.InspectionReport{
		Target:              targetLabel,
		App:                 meta,
		Signature:           sig,
		ProvisioningProfile: profile,
		ProfileError:        profErr,
	}, nil
}

func strFromMap(m map[string]any, key string) string {
	if s, ok := m[key].(string); ok {
		return s
	}
	return ""
}

func strSliceFromMap(m map[string]any, key string) []string {
	raw, ok := m[key].([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func listBasenames(globPattern string) []string {
	matches, _ := filepath.Glob(globPattern)
	sort.Strings(matches)
	out := make([]string, 0, len(matches))
	for _, m := range matches {
		out = append(out, filepath.Base(m))
	}
	return out
}

func listFrameworks(fwDir string) []string {
	entries, err := os.ReadDir(fwDir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		ext := filepath.Ext(e.Name())
		if ext == ".framework" || ext == ".dylib" {
			out = append(out, e.Name())
		}
	}
	sort.Strings(out)
	return out
}
