package codesign

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"howett.net/plist"

	"github.com/desonglll/ipa-signer/internal/domain"
)

// Signer wraps macOS `/usr/bin/codesign` for signing, verification, and inspection.
type Signer struct {
	runner domain.CommandRunner
}

func New(runner domain.CommandRunner) *Signer {
	return &Signer{runner: runner}
}

func (s *Signer) Sign(ctx context.Context, req domain.CodeSignRequest) error {
	args := []string{"--force", "--sign", req.Identity}
	if req.KeychainPath != "" {
		args = append(args, "--keychain", req.KeychainPath)
	}
	if req.EntitlementsPath != "" {
		args = append(args, "--entitlements", req.EntitlementsPath)
	}
	if req.Timestamp == "" || req.Timestamp == "none" {
		args = append(args, "--timestamp=none")
	}
	args = append(args, req.TargetPath)

	res, err := s.runner.Run(ctx, "", "codesign", args...)
	if err != nil {
		detail := strings.TrimSpace(string(res.Stderr))
		if detail == "" {
			detail = strings.TrimSpace(string(res.Stdout))
		}
		return domain.NewError(
			domain.ErrKindSigning,
			fmt.Sprintf("codesign failed for %s: %s", filepath.Base(req.TargetPath), detail),
			"",
			err,
		)
	}
	return nil
}

func (s *Signer) Verify(ctx context.Context, bundlePath string) error {
	res, err := s.runner.Run(ctx, "", "codesign", "--verify", "--deep", "--strict", "--verbose=2", bundlePath)
	if err != nil {
		detail := strings.TrimSpace(string(res.Stderr))
		if detail == "" {
			detail = strings.TrimSpace(string(res.Stdout))
		}
		return domain.NewError(domain.ErrKindSigning, detail, "", err)
	}
	return nil
}

func (s *Signer) Inspect(ctx context.Context, bundlePath string) (domain.CodeSignatureInfo, error) {
	res, err := s.runner.Run(ctx, "", "codesign", "-dvvv", bundlePath)
	// codesign -dvvv prints metadata to stderr
	combined := strings.TrimSpace(string(res.Stderr) + "\n" + string(res.Stdout))
	if err != nil {
		return domain.CodeSignatureInfo{
			Signed:   false,
			RawError: combined,
		}, nil
	}

	info := domain.CodeSignatureInfo{Signed: true}
	for _, line := range strings.Split(combined, "\n") {
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		val = strings.TrimSpace(val)
		switch key {
		case "Identifier":
			info.Identifier = val
		case "Format":
			info.Format = val
		case "TeamIdentifier":
			if val != "not set" {
				info.TeamIdentifier = val
			}
		case "CDHash":
			info.CDHash = val
		case "Signature size":
			info.SignatureSize = val
		case "Signed Time":
			info.SignedTime = val
		case "Timestamp":
			info.Timestamp = val
		case "Authority":
			info.Authorities = append(info.Authorities, val)
		}
	}

	if ent, entErr := s.ExtractEntitlements(ctx, bundlePath); entErr == nil && len(ent) > 0 {
		info.Entitlements = ent
	}
	info.LeafCertSHA1 = s.extractLeafCertSHA1(ctx, bundlePath)
	return info, nil
}

func (s *Signer) ExtractEntitlements(ctx context.Context, bundlePath string) (map[string]any, error) {
	res, err := s.runner.Run(ctx, "", "codesign", "-d", "--entitlements", ":-", "--xml", bundlePath)
	raw := res.Stdout
	if err != nil || len(raw) == 0 {
		res, err = s.runner.Run(ctx, "", "codesign", "-d", "--entitlements", ":-", bundlePath)
		raw = res.Stdout
		if err != nil || len(raw) == 0 {
			return nil, nil
		}
	}

	idx := bytes.Index(raw, []byte("<?xml"))
	if idx < 0 {
		return nil, nil
	}
	var out map[string]any
	if _, err := plist.Unmarshal(raw[idx:], &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Signer) extractLeafCertSHA1(ctx context.Context, bundlePath string) string {
	tmpDir, err := os.MkdirTemp("", "ipa-signer-cert-*")
	if err != nil {
		return ""
	}
	defer os.RemoveAll(tmpDir)

	prefix := filepath.Join(tmpDir, "cert")
	if _, err := s.runner.Run(ctx, "", "codesign", "-d", "--extract-certificates="+prefix, bundlePath); err != nil {
		return ""
	}
	leafBytes, err := os.ReadFile(filepath.Join(tmpDir, "cert0"))
	if err != nil {
		return ""
	}
	sum := sha1.Sum(leafBytes)
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}
