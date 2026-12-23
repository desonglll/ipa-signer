package archive

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/desonglll/ipa-signer/internal/domain"
)

// IPAManager extracts and repacks .ipa archives using macOS native unzip/zip so
// Unix executable permissions and symlinks inside iOS bundles are preserved faithfully.
type IPAManager struct {
	runner domain.CommandRunner
}

func New(runner domain.CommandRunner) *IPAManager {
	return &IPAManager{runner: runner}
}

func (m *IPAManager) ExtractIPA(ctx context.Context, ipaPath string, destDir string) (string, error) {
	absIPA, err := filepath.Abs(ipaPath)
	if err != nil {
		return "", domain.NewError(domain.ErrKindArchive, "failed to resolve IPA path", "", err)
	}
	info, err := os.Stat(absIPA)
	if err != nil || info.IsDir() {
		return "", domain.NewError(domain.ErrKindArchive, fmt.Sprintf("IPA file not found: %s", absIPA), "", err)
	}

	res, err := m.runner.Run(ctx, "", "unzip", "-q", absIPA, "-d", destDir)
	if err != nil {
		detail := strings.TrimSpace(string(res.Stderr))
		if detail == "" {
			detail = strings.TrimSpace(string(res.Stdout))
		}
		return "", domain.NewError(
			domain.ErrKindArchive,
			fmt.Sprintf("failed to extract IPA (archive may be corrupted or invalid): %s", detail),
			"",
			err,
		)
	}
	return m.FindAppBundle(destDir)
}

func (m *IPAManager) FindAppBundle(rootDir string) (string, error) {
	payloadDir := filepath.Join(rootDir, "Payload")
	st, err := os.Stat(payloadDir)
	if err != nil || !st.IsDir() {
		return "", domain.NewError(domain.ErrKindArchive, "IPA archive is missing the Payload directory", "", err)
	}

	entries, err := os.ReadDir(payloadDir)
	if err != nil {
		return "", domain.NewError(domain.ErrKindArchive, "failed to read Payload directory", "", err)
	}

	var apps []string
	for _, entry := range entries {
		if entry.IsDir() && strings.HasSuffix(entry.Name(), ".app") {
			apps = append(apps, filepath.Join(payloadDir, entry.Name()))
		}
	}
	sort.Strings(apps)

	if len(apps) == 0 {
		return "", domain.NewError(domain.ErrKindArchive, "no .app bundle found inside Payload directory", "", nil)
	}
	if len(apps) > 1 {
		names := make([]string, len(apps))
		for i, a := range apps {
			names[i] = filepath.Base(a)
		}
		return "", domain.NewError(
			domain.ErrKindArchive,
			fmt.Sprintf("multiple .app bundles found inside Payload: %s", strings.Join(names, ", ")),
			"",
			nil,
		)
	}
	return apps[0], nil
}

func (m *IPAManager) RepackIPA(ctx context.Context, workDir string, outputIPA string) error {
	absOut, err := filepath.Abs(outputIPA)
	if err != nil {
		return domain.NewError(domain.ErrKindArchive, "failed to resolve output path", "", err)
	}
	if err := os.MkdirAll(filepath.Dir(absOut), 0o755); err != nil {
		return domain.NewError(domain.ErrKindArchive, "failed to create output directory", "", err)
	}

	candidates := []string{"Payload", "SwiftSupport", "Symbols", "BCSymbolMaps"}
	var topEntries []string
	for _, name := range candidates {
		if _, err := os.Stat(filepath.Join(workDir, name)); err == nil {
			topEntries = append(topEntries, name)
		}
	}
	if len(topEntries) == 0 || topEntries[0] != "Payload" {
		return domain.NewError(domain.ErrKindArchive, "working directory is missing Payload; cannot repack IPA", "", nil)
	}

	// Create temporary archive in the destination directory for atomic os.Rename.
	tmpFile, err := os.CreateTemp(filepath.Dir(absOut), ".ipa-signer-out-*.ipa")
	if err != nil {
		return domain.NewError(domain.ErrKindArchive, "failed to create temporary output file", "", err)
	}
	tmpPath := tmpFile.Name()
	_ = tmpFile.Close()
	_ = os.Remove(tmpPath)
	defer func() {
		if tmpPath != "" {
			_ = os.Remove(tmpPath)
		}
	}()

	args := append([]string{"-qry", tmpPath}, topEntries...)
	res, err := m.runner.Run(ctx, workDir, "zip", args...)
	if err != nil {
		detail := strings.TrimSpace(string(res.Stderr))
		if detail == "" {
			detail = strings.TrimSpace(string(res.Stdout))
		}
		return domain.NewError(domain.ErrKindArchive, fmt.Sprintf("failed to repack IPA archive: %s", detail), "", err)
	}

	if err := os.Rename(tmpPath, absOut); err != nil {
		return domain.NewError(domain.ErrKindArchive, "failed to move repacked IPA to destination", "", err)
	}
	tmpPath = ""
	return nil
}
