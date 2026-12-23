package service_test

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"howett.net/plist"

	"github.com/desonglll/ipa-signer/internal/domain"
	"github.com/desonglll/ipa-signer/internal/infra/archive"
	"github.com/desonglll/ipa-signer/internal/infra/codesign"
	"github.com/desonglll/ipa-signer/internal/infra/execx"
	"github.com/desonglll/ipa-signer/internal/infra/keychain"
	"github.com/desonglll/ipa-signer/internal/infra/plistx"
	"github.com/desonglll/ipa-signer/internal/infra/provision"
	"github.com/desonglll/ipa-signer/internal/service"
)

type fakeDeviceManager struct {
	devices         []domain.IOSDevice
	installedTarget string
	launchedBundle  string
}

func (f *fakeDeviceManager) ListDevices(ctx context.Context, includeAll bool, timeout time.Duration) ([]domain.IOSDevice, error) {
	return f.devices, nil
}

func (f *fakeDeviceManager) InstallApp(ctx context.Context, appOrIPA string, dev domain.IOSDevice, timeout time.Duration) (string, error) {
	f.installedTarget = filepath.Base(appOrIPA)
	return "file:///private/var/containers/Bundle/Application/FAKE/" + filepath.Base(appOrIPA), nil
}

func (f *fakeDeviceManager) LaunchApp(ctx context.Context, bundleID string, dev domain.IOSDevice, timeout time.Duration) (*int, error) {
	f.launchedBundle = bundleID
	pid := 9527
	return &pid, nil
}

func mustRun(t *testing.T, dir string, name string, args ...string) {
	t.Helper()
	cmd := exec.Command(name, args...)
	if dir != "" {
		cmd.Dir = dir
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%s %v failed: %v\n%s", name, args, err, string(out))
	}
}

func makeCertAndP12(t *testing.T, dir, cn, pwd, prefix string) (keyPEM, crtPEM, p12Path string, der []byte, sha1Hex string) {
	t.Helper()
	keyPEM = filepath.Join(dir, prefix+"_key.pem")
	crtPEM = filepath.Join(dir, prefix+"_crt.pem")
	crtDER := filepath.Join(dir, prefix+"_crt.der")
	p12Path = filepath.Join(dir, prefix+".p12")
	cfg := filepath.Join(dir, prefix+"_openssl.cnf")

	cnfBody := "[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n[dn]\nCN=" + cn + "\n[ext]\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=codeSigning\n"
	if err := os.WriteFile(cfg, []byte(cnfBody), 0o600); err != nil {
		t.Fatal(err)
	}
	mustRun(t, "", "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", keyPEM, "-out", crtPEM, "-days", "30", "-config", cfg)
	mustRun(t, "", "openssl", "x509", "-in", crtPEM, "-outform", "DER", "-out", crtDER)
	mustRun(t, "", "openssl", "pkcs12", "-export", "-legacy", "-out", p12Path, "-inkey", keyPEM, "-in", crtPEM, "-passout", "pass:"+pwd)

	var err error
	der, err = os.ReadFile(crtDER)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha1.Sum(der)
	sha1Hex = strings.ToUpper(hex.EncodeToString(sum[:]))
	return
}

func makeProfile(t *testing.T, outPath, keyPEM, crtPEM string, certDER []byte, name, appID string, daysValid int, devices []string) string {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	rawMap := map[string]any{
		"AppIDName":                   "Test App",
		"ApplicationIdentifierPrefix": []string{"TEAM123456"},
		"CreationDate":                now.Add(-24 * time.Hour),
		"DeveloperCertificates":       [][]byte{certDER},
		"Entitlements": map[string]any{
			"application-identifier":              appID,
			"com.apple.developer.team-identifier": "TEAM123456",
			"get-task-allow":                      false,
			"keychain-access-groups":              []string{"TEAM123456.*"},
		},
		"ExpirationDate":     now.Add(time.Duration(daysValid) * 24 * time.Hour),
		"Name":               name,
		"ProvisionedDevices": devices,
		"TeamIdentifier":     []string{"TEAM123456"},
		"TeamName":           "Example Team",
		"UUID":               "11111111-2222-3333-4444-555555555555",
		"Version":            1,
	}
	xmlBytes, err := plist.Marshal(rawMap, plist.XMLFormat)
	if err != nil {
		t.Fatal(err)
	}
	tmpPlist := outPath + ".plist"
	if err := os.WriteFile(tmpPlist, xmlBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(tmpPlist)

	mustRun(t, "", "openssl", "cms", "-sign", "-in", tmpPlist, "-out", outPath, "-signer", crtPEM, "-inkey", keyPEM, "-nodetach", "-outform", "DER")
	return outPath
}

func copyMachO(t *testing.T, dst string) {
	t.Helper()
	raw, err := os.ReadFile("/bin/echo")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, raw, 0o755); err != nil {
		t.Fatal(err)
	}
}

func makeSampleIPA(t *testing.T, outIPA string) string {
	t.Helper()
	stage := t.TempDir()
	appDir := filepath.Join(stage, "Payload", "Demo.app")
	if err := os.MkdirAll(appDir, 0o755); err != nil {
		t.Fatal(err)
	}
	copyMachO(t, filepath.Join(appDir, "Demo"))

	infoBytes, err := plist.Marshal(map[string]any{
		"CFBundleExecutable":         "Demo",
		"CFBundleIdentifier":         "com.example.original",
		"CFBundleName":               "Demo",
		"CFBundleDisplayName":        "Original Demo",
		"CFBundleShortVersionString": "1.0.0",
		"CFBundleVersion":            "100",
		"MinimumOSVersion":           "15.0",
		"CFBundleSupportedPlatforms": []string{"iPhoneOS"},
	}, plist.BinaryFormat)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(appDir, "Info.plist"), infoBytes, 0o644); err != nil {
		t.Fatal(err)
	}

	// Localized strings
	lproj := filepath.Join(appDir, "zh-Hans.lproj")
	_ = os.MkdirAll(lproj, 0o755)
	_ = os.WriteFile(filepath.Join(lproj, "InfoPlist.strings"), []byte("\"CFBundleDisplayName\" = \"原始名\";\n"), 0o644)

	// Nested Framework
	fwDir := filepath.Join(appDir, "Frameworks", "Helper.framework")
	_ = os.MkdirAll(fwDir, 0o755)
	copyMachO(t, filepath.Join(fwDir, "Helper"))
	fwPlist, _ := plist.Marshal(map[string]any{
		"CFBundleExecutable":  "Helper",
		"CFBundleIdentifier":  "com.example.original.Helper",
		"CFBundleName":        "Helper",
		"CFBundlePackageType": "FMWK",
		"CFBundleVersion":     "1",
	}, plist.XMLFormat)
	_ = os.WriteFile(filepath.Join(fwDir, "Info.plist"), fwPlist, 0o644)

	// Nested PlugIn
	extDir := filepath.Join(appDir, "PlugIns", "ShareExt.appex")
	_ = os.MkdirAll(extDir, 0o755)
	copyMachO(t, filepath.Join(extDir, "ShareExt"))
	extPlist, _ := plist.Marshal(map[string]any{
		"CFBundleExecutable":  "ShareExt",
		"CFBundleIdentifier":  "com.example.original.ShareExt",
		"CFBundleName":        "ShareExt",
		"CFBundlePackageType": "XPC!",
		"CFBundleVersion":     "1",
	}, plist.XMLFormat)
	_ = os.WriteFile(filepath.Join(extDir, "Info.plist"), extPlist, 0o644)

	mustRun(t, stage, "zip", "-qry", outIPA, "Payload")
	return outIPA
}

func TestEndToEnd_SignVerifyInspectAndDeploy(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	pwd := "secret123"

	keyPEM, crtPEM, p12Path, certDER, certSHA1 := makeCertAndP12(t, tmp, "Go IPA Signer Test", pwd, "primary")
	wildcardProf := makeProfile(t, filepath.Join(tmp, "wild.mobileprovision"), keyPEM, crtPEM, certDER, "Wildcard Profile", "TEAM123456.com.example.*", 90, []string{"00008130-AUTHORIZED"})
	expiredProf := makeProfile(t, filepath.Join(tmp, "expired.mobileprovision"), keyPEM, crtPEM, certDER, "Expired Profile", "TEAM123456.com.example.*", -3, []string{"00008130-AUTHORIZED"})
	sampleIPA := makeSampleIPA(t, filepath.Join(tmp, "Demo.ipa"))

	runner := execx.New()
	arch := archive.New(runner)
	pl := plistx.New(runner)
	prov := provision.New(runner)
	kc := keychain.New(runner)
	cs := codesign.New(runner)

	fakeDevMgr := &fakeDeviceManager{
		devices: []domain.IOSDevice{
			{
				Identifier:      "UUID-AUTH",
				UDID:            "00008130-AUTHORIZED",
				Name:            "Test iPhone",
				Model:           "iPhone16,2",
				ProductFamily:   "iPhone",
				Platform:        "iOS",
				OSVersion:       "18.2",
				TransportType:   "wired",
				PairingState:    "paired",
				ConnectionState: "connected",
				Backend:         "devicectl",
			},
		},
	}

	inspectSvc := service.NewInspectService(arch, pl, prov, cs)
	deploySvc := service.NewDeployService(fakeDevMgr, arch, pl, prov)
	signSvc := service.NewSignService(kc, prov, pl, arch, cs, deploySvc)

	// Record user keychain list before signing
	beforeKCs, err := exec.Command("security", "list-keychains", "-d", "user").Output()
	if err != nil {
		t.Fatal(err)
	}

	// 1. Full sign + metadata patch + install + launch
	outIPA := filepath.Join(tmp, "Demo_signed.ipa")
	res, err := signSvc.Sign(ctx, domain.SignOptions{
		InputIPA:           sampleIPA,
		OutputIPA:          outIPA,
		ProfilePath:        wildcardProf,
		P12Path:            p12Path,
		P12Password:        pwd,
		BundleID:           "com.example.newapp",
		DisplayName:        "新版测试App",
		ShortVersion:       "2.8.0",
		BuildVersion:       "20261223",
		AllowUntrusted:     true,
		Timestamp:          "none",
		VerifyAfterSign:    true,
		InstallAfterSign:   true,
		LaunchAfterInstall: true,
		InstallTimeout:     60 * time.Second,
	}, nil)
	if err != nil {
		t.Fatalf("Sign failed: %v", err)
	}

	// User keychain search list must be restored identically
	afterKCs, err := exec.Command("security", "list-keychains", "-d", "user").Output()
	if err != nil {
		t.Fatal(err)
	}
	if string(beforeKCs) != string(afterKCs) {
		t.Fatalf("keychain search list was not restored!\nbefore:\n%s\nafter:\n%s", beforeKCs, afterKCs)
	}

	if !res.Verified || res.BundleID != "com.example.newapp" || res.IdentitySHA1 != certSHA1 {
		t.Fatalf("unexpected SignResult: %+v", res)
	}
	if res.Install == nil || !res.Install.Launched || fakeDevMgr.installedTarget != "Demo.app" || fakeDevMgr.launchedBundle != "com.example.newapp" {
		t.Fatalf("unexpected deploy result: install=%+v target=%q launched=%q", res.Install, fakeDevMgr.installedTarget, fakeDevMgr.launchedBundle)
	}

	// 2. Verify signed IPA passes all checks
	vrep, err := inspectSvc.VerifyTarget(ctx, outIPA)
	if err != nil {
		t.Fatalf("VerifyTarget error: %v", err)
	}
	if !vrep.OK {
		t.Fatalf("VerifyTarget expected OK, checks=%+v", vrep.Checks)
	}

	// 3. Inspect signed IPA metadata & localized strings & child extension Bundle ID
	irep, err := inspectSvc.InspectTarget(ctx, outIPA)
	if err != nil {
		t.Fatalf("InspectTarget error: %v", err)
	}
	if irep.App.BundleID != "com.example.newapp" || irep.App.DisplayName != "新版测试App" || irep.App.ShortVersion != "2.8.0" || irep.App.BuildVersion != "20261223" {
		t.Fatalf("unexpected inspected AppMetadata: %+v", irep.App)
	}
	if irep.Signature.LeafCertSHA1 != certSHA1 {
		t.Fatalf("expected LeafCertSHA1=%s, got %s", certSHA1, irep.Signature.LeafCertSHA1)
	}

	// Verify nested ShareExt Bundle ID & InfoPlist.strings were synced
	verifyDir := t.TempDir()
	appDir, err := arch.ExtractIPA(ctx, outIPA, verifyDir)
	if err != nil {
		t.Fatal(err)
	}
	extInfo, _, err := pl.ReadMap(filepath.Join(appDir, "PlugIns", "ShareExt.appex", "Info.plist"))
	if err != nil {
		t.Fatal(err)
	}
	if extInfo["CFBundleIdentifier"] != "com.example.newapp.ShareExt" {
		t.Fatalf("expected synced extension bundle id, got %v", extInfo["CFBundleIdentifier"])
	}
	locMap, _, err := pl.ReadMap(filepath.Join(appDir, "zh-Hans.lproj", "InfoPlist.strings"))
	if err != nil {
		t.Fatal(err)
	}
	if locMap["CFBundleDisplayName"] != "新版测试App" {
		t.Fatalf("expected updated localized display name, got %v", locMap["CFBundleDisplayName"])
	}

	// 4. Guards: expired profile rejected
	_, err = signSvc.Sign(ctx, domain.SignOptions{
		InputIPA:       sampleIPA,
		OutputIPA:      filepath.Join(tmp, "should_fail.ipa"),
		ProfilePath:    expiredProf,
		P12Path:        p12Path,
		P12Password:    pwd,
		AllowUntrusted: true,
	}, nil)
	if !domain.IsKind(err, domain.ErrKindProvision) {
		t.Fatalf("expected provisioning error for expired profile, got: %v", err)
	}

	// 5. Guards: unauthorized device rejected BEFORE signing
	fakeDevMgr.devices[0].UDID = "00008130-NOT-ALLOWED"
	blockedOut := filepath.Join(tmp, "blocked.ipa")
	_, err = signSvc.Sign(ctx, domain.SignOptions{
		InputIPA:         sampleIPA,
		OutputIPA:        blockedOut,
		ProfilePath:      wildcardProf,
		P12Path:          p12Path,
		P12Password:      pwd,
		AllowUntrusted:   true,
		InstallAfterSign: true,
	}, nil)
	if !domain.IsKind(err, domain.ErrKindDevice) {
		t.Fatalf("expected device UDID error, got: %v", err)
	}
	if _, statErr := os.Stat(blockedOut); statErr == nil {
		t.Fatalf("output IPA should not have been created when pre-flight device check failed")
	}
}
