package service

import (
	"github.com/desonglll/ipa-signer/internal/domain"
	"github.com/desonglll/ipa-signer/internal/infra/archive"
	"github.com/desonglll/ipa-signer/internal/infra/codesign"
	"github.com/desonglll/ipa-signer/internal/infra/device"
	"github.com/desonglll/ipa-signer/internal/infra/execx"
	"github.com/desonglll/ipa-signer/internal/infra/keychain"
	"github.com/desonglll/ipa-signer/internal/infra/plistx"
	"github.com/desonglll/ipa-signer/internal/infra/provision"
)

// Container wires domain ports, infrastructure adapters, and application services.
type Container struct {
	Keychains  domain.KeychainStore
	Provisions domain.ProvisionParser
	Inspector  *InspectService
	Deployer   *DeployService
	Signer     *SignService
}

// NewDefaultContainer constructs the production macOS dependency graph.
func NewDefaultContainer() *Container {
	runner := execx.New()
	archiver := archive.New(runner)
	plists := plistx.New(runner)
	provisions := provision.New(runner)
	keychains := keychain.New(runner)
	codeSigner := codesign.New(runner)
	devices := device.New(runner)

	inspector := NewInspectService(archiver, plists, provisions, codeSigner)
	deployer := NewDeployService(devices, archiver, plists, provisions)
	signer := NewSignService(keychains, provisions, plists, archiver, codeSigner, deployer)

	return &Container{
		Keychains:  keychains,
		Provisions: provisions,
		Inspector:  inspector,
		Deployer:   deployer,
		Signer:     signer,
	}
}
