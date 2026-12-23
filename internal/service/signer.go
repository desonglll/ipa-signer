package service

import (
	"context"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"howett.net/plist"

	"github.com/desonglll/ipa-signer/internal/domain"
)

// SignService orchestrates end-to-end IPA resigning (and optional deployment to an iOS device).
type SignService struct {
	keychains  domain.KeychainStore
	provisions domain.ProvisionParser
	plists     domain.PlistEditor
	archiver   domain.ArchiveManager
	codeSigner domain.CodeSigner
	deployer   *DeployService
}

func NewSignService(
	keychains domain.KeychainStore,
	provisions domain.ProvisionParser,
	plists domain.PlistEditor,
	archiver domain.ArchiveManager,
	codeSigner domain.CodeSigner,
	deployer *DeployService,
) *SignService {
	return &SignService{
		keychains:  keychains,
		provisions: provisions,
		plists:     plists,
		archiver:   archiver,
		codeSigner: codeSigner,
		deployer:   deployer,
	}
}

func (s *SignService) Sign(ctx context.Context, opts domain.SignOptions, progress domain.ProgressFunc) (*domain.SignResult, error) {
	logf := func(format string, args ...any) {
		if progress != nil {
			progress(fmt.Sprintf(format, args...))
		}
	}

	absInput, err := filepath.Abs(opts.InputIPA)
	if err != nil {
		return nil, domain.NewError(domain.ErrKindInvalidInput, "failed to resolve input IPA path", "", err)
	}
	if st, err := os.Stat(absInput); err != nil || st.IsDir() {
		return nil, domain.NewError(domain.ErrKindInvalidInput, fmt.Sprintf("input IPA not found: %s", absInput), "", err)
	}

	absOutput, err := filepath.Abs(opts.OutputIPA)
	if err != nil {
		return nil, domain.NewError(domain.ErrKindInvalidInput, "failed to resolve output IPA path", "", err)
	}

	// Parse main provisioning profile (if provided)
	var mainProfile *domain.ProvisioningProfile
	if opts.ProfilePath != "" {
		prof, err := s.provisions.Parse(ctx, opts.ProfilePath)
		if err != nil {
			return nil, err
		}
		mainProfile = prof
		logf("Loaded provisioning profile: %s (%s, App ID: %s)", prof.Name, prof.Type, prof.ApplicationID)
		if prof.IsExpired && !opts.IgnoreProfileChecks {
			return nil, domain.NewError(
				domain.ErrKindProvision,
				fmt.Sprintf("provisioning profile %q expired on %v", prof.Name, prof.ExpirationDate),
				"Use a valid profile, or pass --ignore-profile-checks to proceed anyway.",
				nil,
			)
		}
	}

	// Pre-flight target iOS device discovery & UDID authorization check before signing
	wantInstall := opts.InstallAfterSign || opts.DeviceQuery != "" || opts.LaunchAfterInstall
	var targetDevice *domain.IOSDevice
	if wantInstall {
		logf("Discovering target iOS device ...")
		dev, devErr := s.deployer.ResolveDevice(ctx, opts.DeviceQuery, 15*time.Second)
		if devErr != nil {
			return nil, devErr
		}
		targetDevice = &dev
		logf("Target device: %q (%s, iOS %s, %s)", dev.Name, dev.TargetID(), dev.OSVersion, dev.TransportLabel())

		if mainProfile != nil && !opts.IgnoreProfileChecks {
			if mismatch := CheckDeviceInProfile(dev, mainProfile); mismatch != "" {
				return nil, domain.NewError(
					domain.ErrKindDevice,
					mismatch,
					"Add this UDID in the Apple Developer portal and regenerate the profile, or pass --ignore-profile-checks to bypass.",
					nil,
				)
			}
		}
	}

	// Parse extension profiles
	extProfiles := make(map[string]*domain.ProvisioningProfile, len(opts.ExtensionProfiles))
	for key, ppath := range opts.ExtensionProfiles {
		prof, pErr := s.provisions.Parse(ctx, ppath)
		if pErr != nil {
			return nil, pErr
		}
		extProfiles[key] = prof
	}

	// Validate custom entitlements if provided
	var customEntitlements string
	if opts.EntitlementsPath != "" {
		absEnt, entErr := filepath.Abs(opts.EntitlementsPath)
		if entErr != nil {
			return nil, domain.NewError(domain.ErrKindInvalidInput, "failed to resolve entitlements path", "", entErr)
		}
		if st, sErr := os.Stat(absEnt); sErr != nil || st.IsDir() {
			return nil, domain.NewError(domain.ErrKindInvalidInput, fmt.Sprintf("custom entitlements file not found: %s", absEnt), "", sErr)
		}
		customEntitlements = absEnt
	}

	workDir, err := os.MkdirTemp("", "ipa-signer-work-*")
	if err != nil {
		return nil, domain.NewError(domain.ErrKindArchive, "failed to create working directory", "", err)
	}
	defer os.RemoveAll(workDir)

	var (
		selectedID       domain.SigningIdentity
		appDir           string
		effectiveBID     string
		plistChanges     []domain.PlistChange
		nestedChanges    []domain.NestedBundleChange
		signedComponents []string
		verified         bool
	)

	// Run signing inside a scoped function so the ephemeral .p12 keychain is always closed promptly
	err = func() error {
		var kcPath string
		if opts.P12Path != "" {
			ekc, kcErr := s.keychains.OpenP12(ctx, opts.P12Path, opts.P12Password)
			if kcErr != nil {
				return kcErr
			}
			defer ekc.Close()
			kcPath = ekc.Path()
			logf("Imported .p12 into isolated temporary keychain (with Xcode Apple WWDR intermediates)")
		}

		// Resolve signing identity
		if opts.P12Path == "" && opts.IdentityQuery == "-" {
			selectedID = domain.SigningIdentity{SHA1: "-", Name: "Ad-Hoc (-)", Valid: true}
		} else {
			if opts.P12Path == "" && strings.TrimSpace(opts.IdentityQuery) == "" {
				return domain.NewError(
					domain.ErrKindKeychain,
					"no signing identity specified",
					"Provide --identity <name-or-sha1> for a Keychain certificate, or --p12 <file.p12>.",
					nil,
				)
			}
			identities, listErr := s.keychains.ListIdentities(ctx, kcPath, true)
			if listErr != nil {
				return listErr
			}
			sel, selErr := SelectIdentity(identities, opts.IdentityQuery, opts.AllowUntrusted)
			if selErr != nil {
				return selErr
			}
			selectedID = sel
		}

		logf("Using signing identity: %q (%s)", selectedID.Name, selectedID.SHA1)
		if !selectedID.Valid {
			logf("Warning: certificate status is %s (allowed via --allow-untrusted)", selectedID.StatusReason)
		}

		// Cross-check signing certificate against provisioning profile
		if mainProfile != nil && selectedID.SHA1 != "-" && len(mainProfile.Certificates) > 0 {
			if !mainProfile.ContainsCertificateSHA1(selectedID.SHA1) {
				var shaList []string
				for _, c := range mainProfile.Certificates {
					shaList = append(shaList, c.SHA1)
				}
				msg := fmt.Sprintf(
					"signing certificate (%s) is not authorized by profile %q (profile allows: %s)",
					selectedID.SHA1, mainProfile.Name, strings.Join(shaList, ", "),
				)
				if !opts.IgnoreProfileChecks {
					return domain.NewError(
						domain.ErrKindProvision,
						msg,
						"Verify that the certificate matches the provisioning profile, or pass --ignore-profile-checks to bypass.",
						nil,
					)
				}
				logf("Warning: %s", msg)
			}
		}

		// 1. Extract IPA
		logf("Extracting IPA: %s ...", filepath.Base(absInput))
		extractedApp, exErr := s.archiver.ExtractIPA(ctx, absInput, workDir)
		if exErr != nil {
			return exErr
		}
		appDir = extractedApp
		logf("Located app bundle: Payload/%s", filepath.Base(appDir))

		// 2. Optional PlugIns / Watch removal
		if opts.RemovePlugins {
			pDir := filepath.Join(appDir, "PlugIns")
			if st, sErr := os.Stat(pDir); sErr == nil && st.IsDir() {
				if rmErr := os.RemoveAll(pDir); rmErr != nil {
					return domain.NewError(domain.ErrKindArchive, "failed to remove PlugIns directory", "", rmErr)
				}
				logf("Removed PlugIns directory")
			}
		}
		if opts.RemoveWatch {
			for _, wname := range []string{"Watch", "com.apple.WatchPlaceholder"} {
				wDir := filepath.Join(appDir, wname)
				if st, sErr := os.Stat(wDir); sErr == nil && st.IsDir() {
					if rmErr := os.RemoveAll(wDir); rmErr != nil {
						return domain.NewError(domain.ErrKindArchive, fmt.Sprintf("failed to remove %s directory", wname), "", rmErr)
					}
					logf("Removed %s directory", wname)
				}
			}
		}

		// 3. Determine effective Bundle ID
		infoMap, _, readErr := s.plists.ReadMap(filepath.Join(appDir, "Info.plist"))
		if readErr != nil {
			return readErr
		}
		origBundleID, _ := infoMap["CFBundleIdentifier"].(string)
		targetBundleID := opts.BundleID

		if mainProfile != nil {
			if targetBundleID != "" {
				if !mainProfile.MatchesBundleID(targetBundleID) {
					msg := fmt.Sprintf("requested bundle ID (%s) does not match profile pattern (%s)", targetBundleID, mainProfile.BundleIDPattern)
					if !opts.IgnoreProfileChecks {
						return domain.NewError(domain.ErrKindProvision, msg, "Pass --ignore-profile-checks to force this bundle ID.", nil)
					}
					logf("Warning: %s", msg)
				}
			} else if !mainProfile.IsWildcard && mainProfile.BundleIDPattern != "" && origBundleID != mainProfile.BundleIDPattern {
				targetBundleID = mainProfile.BundleIDPattern
				logf("Profile specifies an explicit App ID; updating bundle ID: %s -> %s", origBundleID, targetBundleID)
			}
		}

		effectiveBID = origBundleID
		if targetBundleID != "" {
			effectiveBID = targetBundleID
		}

		// 4. Patch Info.plist & nested extension Bundle IDs
		pChanges, pErr := s.plists.UpdateInfoPlist(ctx, appDir, domain.InfoPlistPatch{
			BundleID:     targetBundleID,
			DisplayName:  opts.DisplayName,
			ShortVersion: opts.ShortVersion,
			BuildVersion: opts.BuildVersion,
		})
		if pErr != nil {
			return pErr
		}
		plistChanges = pChanges
		for _, ch := range plistChanges {
			if ch.OldValue != "" {
				logf("Updated %s: %s -> %s", ch.Field, ch.OldValue, ch.NewValue)
			} else {
				logf("Set %s: %s", ch.Field, ch.NewValue)
			}
		}

		if targetBundleID != "" && origBundleID != "" && targetBundleID != origBundleID {
			nChanges, nErr := s.plists.SyncNestedBundleIDs(appDir, origBundleID, targetBundleID)
			if nErr != nil {
				return nErr
			}
			nestedChanges = nChanges
			for _, nc := range nestedChanges {
				logf("Synced nested bundle ID (%s): %s -> %s", nc.RelativePath, nc.OldBundleID, nc.NewBundleID)
			}
		}

		// 5. Embed provisioning profile
		if mainProfile != nil {
			if cpErr := copyFile(mainProfile.Path, filepath.Join(appDir, "embedded.mobileprovision")); cpErr != nil {
				return domain.NewError(domain.ErrKindArchive, "failed to write embedded.mobileprovision", "", cpErr)
			}
			logf("Embedded provisioning profile")
		}

		// 6. Prepare main app Entitlements
		entFile, entErr := s.prepareMainEntitlements(ctx, workDir, appDir, effectiveBID, customEntitlements, mainProfile, opts.PreserveWildcardAppID, logf)
		if entErr != nil {
			return entErr
		}

		// 7. Recursively sign nested components inside-out
		nestedTargets, walkErr := discoverNestedTargets(appDir)
		if walkErr != nil {
			return walkErr
		}
		if len(nestedTargets) > 0 {
			logf("Signing %d nested component(s) (Frameworks / dylibs / PlugIns) ...", len(nestedTargets))
		}

		for idx, item := range nestedTargets {
			rel, _ := filepath.Rel(appDir, item)
			var itemEnt string

			ext := filepath.Ext(item)
			if ext == ".appex" || ext == ".app" {
				if extProf := s.matchExtensionProfile(item, extProfiles); extProf != nil {
					if cpErr := copyFile(extProf.Path, filepath.Join(item, "embedded.mobileprovision")); cpErr != nil {
						return domain.NewError(domain.ErrKindArchive, fmt.Sprintf("failed to embed extension profile (%s)", rel), "", cpErr)
					}
					extBid := ""
					if emap, _, eErr := s.plists.ReadMap(filepath.Join(item, "Info.plist")); eErr == nil {
						extBid, _ = emap["CFBundleIdentifier"].(string)
					}
					itemEnt = filepath.Join(workDir, fmt.Sprintf("ext_entitlements_%d.plist", idx))
					if wErr := s.plists.WriteMap(itemEnt, extProf.ResolvedEntitlements(extBid, opts.PreserveWildcardAppID), plist.XMLFormat); wErr != nil {
						return wErr
					}
					if opts.Verbose {
						logf("  Embedded extension profile for %s: %s", rel, extProf.Name)
					}
				} else if existingEnt, eErr := s.codeSigner.ExtractEntitlements(ctx, item); eErr == nil && len(existingEnt) > 0 {
					itemEnt = filepath.Join(workDir, fmt.Sprintf("ext_entitlements_%d.plist", idx))
					if wErr := s.plists.WriteMap(itemEnt, existingEnt, plist.XMLFormat); wErr != nil {
						return wErr
					}
				}
			}

			if sErr := s.codeSigner.Sign(ctx, domain.CodeSignRequest{
				TargetPath:       item,
				Identity:         selectedID.SHA1,
				KeychainPath:     kcPath,
				EntitlementsPath: itemEnt,
				Timestamp:        opts.Timestamp,
			}); sErr != nil {
				return sErr
			}
			signedComponents = append(signedComponents, rel)
			if opts.Verbose {
				logf("  Signed %s", rel)
			}
		}

		// 8. Sign main .app bundle
		logf("Signing main app bundle: %s ...", filepath.Base(appDir))
		if sErr := s.codeSigner.Sign(ctx, domain.CodeSignRequest{
			TargetPath:       appDir,
			Identity:         selectedID.SHA1,
			KeychainPath:     kcPath,
			EntitlementsPath: entFile,
			Timestamp:        opts.Timestamp,
		}); sErr != nil {
			return sErr
		}
		signedComponents = append(signedComponents, filepath.Base(appDir))

		// 9. Verify signature on disk
		if opts.VerifyAfterSign {
			logf("Verifying signature integrity (codesign --verify --deep --strict) ...")
			if vErr := s.codeSigner.Verify(ctx, appDir); vErr != nil {
				return domain.NewError(domain.ErrKindSigning, fmt.Sprintf("post-sign verification failed: %s", vErr.Error()), "", vErr)
			}
			verified = true
			logf("Code signature verified")
		}
		return nil
	}()
	if err != nil {
		return nil, err
	}

	// 10. Atomically repack IPA
	logf("Repacking IPA -> %s ...", absOutput)
	if err := s.archiver.RepackIPA(ctx, workDir, absOutput); err != nil {
		return nil, err
	}

	result := &domain.SignResult{
		OutputIPA:          absOutput,
		AppName:            filepath.Base(appDir),
		IdentityName:       selectedID.Name,
		IdentitySHA1:       selectedID.SHA1,
		BundleID:           effectiveBID,
		SignedComponents:   signedComponents,
		PlistChanges:       plistChanges,
		NestedBundleChange: nestedChanges,
		Verified:           verified,
	}
	if mainProfile != nil {
		result.ProfileName = mainProfile.Name
	}

	// 11. Optional post-sign installation to target iOS device
	if wantInstall && targetDevice != nil {
		instRes, instErr := s.deployer.Install(ctx, DeployOptions{
			TargetPath:        absOutput,
			Device:            *targetDevice,
			Launch:            opts.LaunchAfterInstall,
			IgnoreDeviceCheck: opts.IgnoreProfileChecks,
			Timeout:           opts.InstallTimeout,
		}, progress)
		if instErr != nil {
			return result, instErr
		}
		result.Install = instRes
	}

	return result, nil
}

func (s *SignService) prepareMainEntitlements(
	ctx context.Context,
	workDir string,
	appDir string,
	effectiveBID string,
	customEntitlements string,
	mainProfile *domain.ProvisioningProfile,
	preserveWildcard bool,
	logf func(string, ...any),
) (string, error) {
	if customEntitlements != "" {
		logf("Using custom entitlements: %s", filepath.Base(customEntitlements))
		return customEntitlements, nil
	}

	entPath := filepath.Join(workDir, "main_entitlements.plist")
	if mainProfile != nil {
		resolved := mainProfile.ResolvedEntitlements(effectiveBID, preserveWildcard)
		if err := s.plists.WriteMap(entPath, resolved, plist.XMLFormat); err != nil {
			return "", err
		}
		logf("Generated entitlements from profile (application-identifier=%v)", resolved["application-identifier"])
		return entPath, nil
	}

	// Fallback 1: existing embedded.mobileprovision inside app
	existingEmbedded := filepath.Join(appDir, "embedded.mobileprovision")
	if st, err := os.Stat(existingEmbedded); err == nil && !st.IsDir() {
		if embProf, err := s.provisions.Parse(ctx, existingEmbedded); err == nil {
			resolved := embProf.ResolvedEntitlements(effectiveBID, preserveWildcard)
			if err := s.plists.WriteMap(entPath, resolved, plist.XMLFormat); err == nil {
				logf("No --profile specified; extracted entitlements from existing embedded.mobileprovision")
				return entPath, nil
			}
		}
	}

	// Fallback 2: existing codesign entitlements
	if existingEnt, err := s.codeSigner.ExtractEntitlements(ctx, appDir); err == nil && len(existingEnt) > 0 {
		if err := s.plists.WriteMap(entPath, existingEnt, plist.XMLFormat); err == nil {
			logf("No --profile specified; preserving existing code signature entitlements")
			return entPath, nil
		}
	}

	return "", nil
}

func (s *SignService) matchExtensionProfile(bundlePath string, extProfiles map[string]*domain.ProvisioningProfile) *domain.ProvisioningProfile {
	if len(extProfiles) == 0 {
		return nil
	}
	var childBid string
	if info, _, err := s.plists.ReadMap(filepath.Join(bundlePath, "Info.plist")); err == nil {
		childBid, _ = info["CFBundleIdentifier"].(string)
	}
	base := filepath.Base(bundlePath)
	stem := strings.TrimSuffix(base, filepath.Ext(base))
	for _, key := range []string{childBid, base, stem} {
		if key != "" {
			if p, ok := extProfiles[key]; ok {
				return p
			}
		}
	}
	if childBid != "" {
		for _, p := range extProfiles {
			if !p.IsWildcard && p.MatchesBundleID(childBid) {
				return p
			}
		}
	}
	return nil
}

func discoverNestedTargets(appDir string) ([]string, error) {
	type entry struct {
		path     string
		depth    int
		isBundle bool
	}

	var items []entry
	err := filepath.WalkDir(appDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if path == appDir {
			return nil
		}
		if d.IsDir() && d.Name() == "_CodeSignature" {
			return filepath.SkipDir
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		rel, err := filepath.Rel(appDir, path)
		if err != nil {
			return nil
		}
		depth := len(strings.Split(rel, string(os.PathSeparator)))
		ext := filepath.Ext(d.Name())

		if !d.IsDir() && (ext == ".dylib" || ext == ".so") {
			items = append(items, entry{path: path, depth: depth, isBundle: false})
		} else if d.IsDir() && (ext == ".framework" || ext == ".appex" || ext == ".app" || ext == ".xpc") {
			items = append(items, entry{path: path, depth: depth, isBundle: true})
		}
		return nil
	})
	if err != nil {
		return nil, domain.NewError(domain.ErrKindArchive, "failed to walk nested bundle components", "", err)
	}

	// Sort deepest first; at equal depth sign bare binaries before bundle directories
	sort.Slice(items, func(i, j int) bool {
		if items[i].depth != items[j].depth {
			return items[i].depth > items[j].depth
		}
		if items[i].isBundle != items[j].isBundle {
			return !items[i].isBundle
		}
		return items[i].path < items[j].path
	})

	out := make([]string, len(items))
	for i, it := range items {
		out[i] = it.path
	}
	return out, nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer out.Close()

	if _, err := io.Copy(out, in); err != nil {
		return err
	}
	return out.Close()
}
