package keychain

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/desonglll/ipa-signer/internal/domain"
)

var identityLineRe = regexp.MustCompile(`^\s*\d+\)\s+([0-9A-Fa-f]{40})\s+"([^"]+)"(?:\s+\(([^)]+)\))?\s*$`)

// Store interacts with macOS Keychain (`security`) and isolated temporary keychains for .p12 files.
type Store struct {
	runner domain.CommandRunner
}

func New(runner domain.CommandRunner) *Store {
	return &Store{runner: runner}
}

func (s *Store) ListIdentities(ctx context.Context, keychainPath string, includeInvalid bool) ([]domain.SigningIdentity, error) {
	args := []string{"find-identity"}
	if !includeInvalid {
		args = append(args, "-v")
	}
	args = append(args, "-p", "codesigning")
	if keychainPath != "" {
		args = append(args, keychainPath)
	}

	res, err := s.runner.Run(ctx, "", "security", args...)
	if err != nil {
		detail := strings.TrimSpace(string(res.Stderr))
		if detail == "" {
			detail = strings.TrimSpace(string(res.Stdout))
		}
		return nil, domain.NewError(domain.ErrKindKeychain, fmt.Sprintf("failed to list keychain signing identities: %s", detail), "", err)
	}
	return ParseFindIdentityOutput(string(res.Stdout), !includeInvalid), nil
}

// ParseFindIdentityOutput parses `security find-identity [-v] -p codesigning` output.
// When validOnly is false, it reads both "Matching identities" and "Valid identities only"
// so any identity confirmed in "Valid identities only" is reliably marked Valid=true.
func ParseFindIdentityOutput(output string, validOnly bool) []domain.SigningIdentity {
	if validOnly {
		var identities []domain.SigningIdentity
		seen := make(map[string]struct{})
		for _, line := range strings.Split(output, "\n") {
			m := identityLineRe.FindStringSubmatch(line)
			if len(m) < 3 {
				continue
			}
			sha1 := strings.ToUpper(m[1])
			name := m[2]
			key := sha1 + "|" + name
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}
			identities = append(identities, domain.SigningIdentity{
				SHA1:  sha1,
				Name:  name,
				Valid: true,
			})
		}
		return identities
	}

	var identities []domain.SigningIdentity
	indexByKey := make(map[string]int)
	section := ""

	for _, line := range strings.Split(output, "\n") {
		trimmed := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(trimmed, "Matching identities"):
			section = "matching"
			continue
		case strings.HasPrefix(trimmed, "Valid identities only"):
			section = "valid"
			continue
		}

		m := identityLineRe.FindStringSubmatch(line)
		if len(m) < 3 {
			continue
		}
		sha1 := strings.ToUpper(m[1])
		name := m[2]
		reason := ""
		if len(m) > 3 {
			reason = m[3]
		}
		key := sha1 + "|" + name

		if section == "valid" {
			if idx, ok := indexByKey[key]; ok {
				identities[idx].Valid = true
				identities[idx].StatusReason = ""
			} else {
				indexByKey[key] = len(identities)
				identities = append(identities, domain.SigningIdentity{
					SHA1:  sha1,
					Name:  name,
					Valid: true,
				})
			}
			continue
		}

		if section == "matching" {
			if _, dup := indexByKey[key]; dup {
				continue
			}
			indexByKey[key] = len(identities)
			identities = append(identities, domain.SigningIdentity{
				SHA1:         sha1,
				Name:         name,
				Valid:        reason == "",
				StatusReason: reason,
			})
		}
	}
	return identities
}

type ephemeralKC struct {
	runner         domain.CommandRunner
	tmpDir         string
	kcPath         string
	origKeychains  []string
	searchModified bool
}

func (e *ephemeralKC) Path() string { return e.kcPath }

func (e *ephemeralKC) Close() error {
	ctx := context.Background()
	if e.searchModified && len(e.origKeychains) > 0 {
		args := append([]string{"list-keychains", "-d", "user", "-s"}, e.origKeychains...)
		_, _ = e.runner.Run(ctx, "", "security", args...)
	}
	_, _ = e.runner.Run(ctx, "", "security", "delete-keychain", e.kcPath)
	return os.RemoveAll(e.tmpDir)
}

// OpenP12 creates an isolated temporary keychain, imports Xcode's Apple WWDR intermediate certs
// (G3/G6) plus the given .p12, and temporarily appends the keychain to the user search list so
// codesign & SecTrust can build a complete Apple trust chain. Calling Close() restores everything.
func (s *Store) OpenP12(ctx context.Context, p12Path string, password string) (domain.EphemeralKeychain, error) {
	absP12, err := filepath.Abs(p12Path)
	if err != nil {
		return nil, domain.NewError(domain.ErrKindKeychain, "failed to resolve .p12 path", "", err)
	}
	st, err := os.Stat(absP12)
	if err != nil || st.IsDir() {
		return nil, domain.NewError(domain.ErrKindKeychain, fmt.Sprintf(".p12 file not found: %s", absP12), "", err)
	}

	tmpDir, err := os.MkdirTemp("", "ipa-signer-kc-*")
	if err != nil {
		return nil, domain.NewError(domain.ErrKindKeychain, "failed to create temporary directory", "", err)
	}
	if realDir, symErr := filepath.EvalSymlinks(tmpDir); symErr == nil {
		tmpDir = realDir
	}
	_ = os.Chmod(tmpDir, 0o700)

	kcPath := filepath.Join(tmpDir, "ephemeral.keychain-db")
	kcPass, err := randomHex(24)
	if err != nil {
		_ = os.RemoveAll(tmpDir)
		return nil, domain.NewError(domain.ErrKindKeychain, "failed to generate ephemeral keychain password", "", err)
	}

	origKeychains := s.getUserKeychains(ctx)
	ekc := &ephemeralKC{
		runner:        s.runner,
		tmpDir:        tmpDir,
		kcPath:        kcPath,
		origKeychains: origKeychains,
	}

	runStep := func(hint string, args ...string) error {
		res, runErr := s.runner.Run(ctx, "", "security", args...)
		if runErr != nil {
			detail := strings.TrimSpace(string(res.Stderr))
			if detail == "" {
				detail = strings.TrimSpace(string(res.Stdout))
			}
			return domain.NewError(domain.ErrKindKeychain, fmt.Sprintf("%s: %s", hint, detail), "", runErr)
		}
		return nil
	}

	if err := runStep("failed to create temporary keychain", "create-keychain", "-p", kcPass, kcPath); err != nil {
		_ = ekc.Close()
		return nil, err
	}
	if err := runStep("failed to configure temporary keychain", "set-keychain-settings", "-lut", "21600", kcPath); err != nil {
		_ = ekc.Close()
		return nil, err
	}
	if err := runStep("failed to unlock temporary keychain", "unlock-keychain", "-p", kcPass, kcPath); err != nil {
		_ = ekc.Close()
		return nil, err
	}

	if err := runStep(
		"failed to import .p12 certificate (verify password and file integrity)",
		"import", absP12,
		"-k", kcPath,
		"-P", password,
		"-T", "/usr/bin/codesign",
		"-T", "/usr/bin/security",
	); err != nil {
		_ = ekc.Close()
		return nil, err
	}

	// Import only the Xcode Apple WWDR intermediate cert(s) whose Subject / SubjectKeyId
	// actually matches the imported .p12 certificate's Issuer / AuthorityKeyId.
	// Importing multiple WWDR generations with identical CN into the same keychain causes
	// codesign chain-building collisions (errSecInternalComponent).
	s.importMatchingWWDRCerts(ctx, kcPath)

	if err := runStep(
		"failed to configure key partition list on temporary keychain",
		"set-key-partition-list",
		"-S", "apple-tool:,apple:,codesign:",
		"-s",
		"-k", kcPass,
		kcPath,
	); err != nil {
		_ = ekc.Close()
		return nil, err
	}

	if len(origKeychains) > 0 {
		// Prepend temp keychain ahead of user keychains so fresh Xcode WWDR G3/G6 certs
		// take precedence over any expired legacy WWDR G1 cert in login.keychain-db.
		args := append([]string{"list-keychains", "-d", "user", "-s", kcPath}, origKeychains...)
		if _, err := s.runner.Run(ctx, "", "security", args...); err == nil {
			ekc.searchModified = true
		}
	}

	return ekc, nil
}

func (s *Store) getUserKeychains(ctx context.Context) []string {
	res, err := s.runner.Run(ctx, "", "security", "list-keychains", "-d", "user")
	if err != nil {
		return nil
	}
	var out []string
	for _, line := range strings.Split(string(res.Stdout), "\n") {
		trimmed := strings.Trim(strings.TrimSpace(line), `"`)
		if trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func (s *Store) importMatchingWWDRCerts(ctx context.Context, kcPath string) {
	res, err := s.runner.Run(ctx, "", "security", "find-certificate", "-a", "-p", kcPath)
	if err != nil || len(res.Stdout) == 0 {
		return
	}

	var leaves []*x509.Certificate
	rest := res.Stdout
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type == "CERTIFICATE" {
			if cert, parseErr := x509.ParseCertificate(block.Bytes); parseErr == nil {
				leaves = append(leaves, cert)
			}
		}
	}
	if len(leaves) == 0 {
		return
	}

	for _, cerPath := range s.findXcodeWWDRCerts(ctx) {
		ca := parseCertFile(cerPath)
		if ca == nil {
			continue
		}
		for _, leaf := range leaves {
			if matchesIssuer(leaf, ca) {
				_, _ = s.runner.Run(ctx, "", "security", "import", cerPath, "-k", kcPath)
				break
			}
		}
	}
}

func parseCertFile(path string) *x509.Certificate {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	if block, _ := pem.Decode(raw); block != nil && block.Type == "CERTIFICATE" {
		raw = block.Bytes
	}
	cert, err := x509.ParseCertificate(raw)
	if err != nil {
		return nil
	}
	return cert
}

func matchesIssuer(leaf *x509.Certificate, ca *x509.Certificate) bool {
	if len(leaf.AuthorityKeyId) > 0 && len(ca.SubjectKeyId) > 0 {
		return bytes.Equal(leaf.AuthorityKeyId, ca.SubjectKeyId)
	}
	return bytes.Equal(leaf.RawIssuer, ca.RawSubject)
}

func (s *Store) findXcodeWWDRCerts(ctx context.Context) []string {
	var searchDirs []string
	if res, err := s.runner.Run(ctx, "", "xcode-select", "-p"); err == nil {
		devDir := strings.TrimSpace(string(res.Stdout))
		if devDir != "" {
			searchDirs = append(searchDirs, filepath.Join(
				filepath.Dir(devDir),
				"SharedFrameworks", "DVTFoundation.framework", "Versions", "A", "Resources",
			))
		}
	}
	defaultDir := "/Applications/Xcode.app/Contents/SharedFrameworks/DVTFoundation.framework/Versions/A/Resources"
	searchDirs = append(searchDirs, defaultDir)

	seen := make(map[string]struct{})
	var certs []string
	for _, dir := range searchDirs {
		matches, _ := filepath.Glob(filepath.Join(dir, "AppleWWDR*.cer"))
		sort.Strings(matches)
		for _, m := range matches {
			abs, err := filepath.Abs(m)
			if err != nil {
				continue
			}
			if _, ok := seen[abs]; !ok {
				seen[abs] = struct{}{}
				certs = append(certs, abs)
			}
		}
	}
	return certs
}

func randomHex(nBytes int) (string, error) {
	buf := make([]byte, nBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}
