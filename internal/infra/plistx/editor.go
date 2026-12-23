package plistx

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"howett.net/plist"

	"github.com/desonglll/ipa-signer/internal/domain"
)

// Editor reads and writes Apple XML/Binary plists and localized InfoPlist.strings.
type Editor struct {
	runner domain.CommandRunner
}

func New(runner domain.CommandRunner) *Editor {
	return &Editor{runner: runner}
}

func (e *Editor) ReadMap(path string) (map[string]any, int, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, 0, domain.NewError(domain.ErrKindArchive, fmt.Sprintf("failed to read plist: %s", path), "", err)
	}
	var data map[string]any
	format, err := plist.Unmarshal(raw, &data)
	if err != nil {
		return nil, 0, domain.NewError(domain.ErrKindArchive, fmt.Sprintf("failed to parse plist: %s", path), "", err)
	}
	if data == nil {
		data = map[string]any{}
	}
	return data, format, nil
}

func (e *Editor) WriteMap(path string, data map[string]any, format int) error {
	if format == 0 {
		format = plist.XMLFormat
	}
	encoded, err := plist.Marshal(data, format)
	if err != nil {
		return domain.NewError(domain.ErrKindArchive, fmt.Sprintf("failed to encode plist: %s", path), "", err)
	}
	if err := os.WriteFile(path, encoded, 0o644); err != nil {
		return domain.NewError(domain.ErrKindArchive, fmt.Sprintf("failed to write plist: %s", path), "", err)
	}
	return nil
}

func (e *Editor) UpdateInfoPlist(ctx context.Context, appDir string, patch domain.InfoPlistPatch) ([]domain.PlistChange, error) {
	infoPath := filepath.Join(appDir, "Info.plist")
	data, format, err := e.ReadMap(infoPath)
	if err != nil {
		return nil, err
	}

	var changes []domain.PlistChange
	if patch.BundleID != "" {
		oldVal := stringVal(data["CFBundleIdentifier"])
		if oldVal != patch.BundleID {
			data["CFBundleIdentifier"] = patch.BundleID
			changes = append(changes, domain.PlistChange{
				Field:    "CFBundleIdentifier",
				OldValue: oldVal,
				NewValue: patch.BundleID,
			})
		}
	}

	if patch.DisplayName != "" {
		oldVal := stringVal(data["CFBundleDisplayName"])
		data["CFBundleDisplayName"] = patch.DisplayName
		changes = append(changes, domain.PlistChange{
			Field:    "CFBundleDisplayName",
			OldValue: oldVal,
			NewValue: patch.DisplayName,
		})
		if _, exists := data["CFBundleName"]; !exists {
			data["CFBundleName"] = patch.DisplayName
		}
		if updatedFiles := e.updateLocalizedDisplayNames(ctx, appDir, patch.DisplayName); len(updatedFiles) > 0 {
			changes = append(changes, domain.PlistChange{
				Field:    "InfoPlist.strings",
				NewValue: strings.Join(updatedFiles, ", "),
			})
		}
	}

	if patch.ShortVersion != "" {
		oldVal := stringVal(data["CFBundleShortVersionString"])
		data["CFBundleShortVersionString"] = patch.ShortVersion
		changes = append(changes, domain.PlistChange{
			Field:    "CFBundleShortVersionString",
			OldValue: oldVal,
			NewValue: patch.ShortVersion,
		})
	}

	if patch.BuildVersion != "" {
		oldVal := stringVal(data["CFBundleVersion"])
		data["CFBundleVersion"] = patch.BuildVersion
		changes = append(changes, domain.PlistChange{
			Field:    "CFBundleVersion",
			OldValue: oldVal,
			NewValue: patch.BuildVersion,
		})
	}

	if len(changes) > 0 {
		if err := e.WriteMap(infoPath, data, format); err != nil {
			return nil, err
		}
	}
	return changes, nil
}

func (e *Editor) updateLocalizedDisplayNames(ctx context.Context, appDir string, displayName string) []string {
	matches, err := filepath.Glob(filepath.Join(appDir, "*.lproj", "InfoPlist.strings"))
	if err != nil || len(matches) == 0 {
		return nil
	}
	sort.Strings(matches)

	var updated []string
	for _, stringsPath := range matches {
		raw, err := os.ReadFile(stringsPath)
		if err != nil {
			continue
		}
		targetFmt := plist.XMLFormat
		if bytes.HasPrefix(raw, []byte("bplist00")) {
			targetFmt = plist.BinaryFormat
		}

		// Convert any OpenStep .strings / XML / binary plist to XML via macOS plutil
		res, err := e.runner.Run(ctx, "", "plutil", "-convert", "xml1", "-o", "-", stringsPath)
		if err != nil || len(res.Stdout) == 0 {
			continue
		}
		var localized map[string]any
		if _, err := plist.Unmarshal(res.Stdout, &localized); err != nil || localized == nil {
			continue
		}
		if _, hasKey := localized["CFBundleDisplayName"]; !hasKey {
			continue
		}
		localized["CFBundleDisplayName"] = displayName
		if err := e.WriteMap(stringsPath, localized, targetFmt); err != nil {
			continue
		}
		if rel, err := filepath.Rel(appDir, stringsPath); err == nil {
			updated = append(updated, rel)
		}
	}
	return updated
}

func (e *Editor) SyncNestedBundleIDs(appDir string, oldBundleID string, newBundleID string) ([]domain.NestedBundleChange, error) {
	if oldBundleID == "" || oldBundleID == newBundleID {
		return nil, nil
	}
	prefix := oldBundleID + "."

	patterns := []string{
		filepath.Join(appDir, "PlugIns", "*.appex"),
		filepath.Join(appDir, "Watch", "*.app"),
		filepath.Join(appDir, "Watch", "*.app", "PlugIns", "*.appex"),
	}

	var bundles []string
	for _, pat := range patterns {
		found, _ := filepath.Glob(pat)
		bundles = append(bundles, found...)
	}
	sort.Strings(bundles)

	var changes []domain.NestedBundleChange
	for _, bundle := range bundles {
		infoPath := filepath.Join(bundle, "Info.plist")
		if _, err := os.Stat(infoPath); err != nil {
			continue
		}
		data, format, err := e.ReadMap(infoPath)
		if err != nil {
			return nil, err
		}

		modified := false
		if childID := stringVal(data["CFBundleIdentifier"]); strings.HasPrefix(childID, prefix) {
			newChildID := newBundleID + childID[len(oldBundleID):]
			data["CFBundleIdentifier"] = newChildID
			rel, _ := filepath.Rel(appDir, bundle)
			changes = append(changes, domain.NestedBundleChange{
				RelativePath: rel,
				OldBundleID:  childID,
				NewBundleID:  newChildID,
			})
			modified = true
		}

		if stringVal(data["WKCompanionAppBundleIdentifier"]) == oldBundleID {
			data["WKCompanionAppBundleIdentifier"] = newBundleID
			modified = true
		}

		if nsExt, ok := data["NSExtension"].(map[string]any); ok {
			if attrs, ok := nsExt["NSExtensionAttributes"].(map[string]any); ok {
				if wkAppID := stringVal(attrs["WKAppBundleIdentifier"]); strings.HasPrefix(wkAppID, prefix) {
					attrs["WKAppBundleIdentifier"] = newBundleID + wkAppID[len(oldBundleID):]
					modified = true
				}
			}
		}

		if modified {
			if err := e.WriteMap(infoPath, data, format); err != nil {
				return nil, err
			}
		}
	}
	return changes, nil
}

func stringVal(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}
