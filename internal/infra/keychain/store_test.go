package keychain_test

import (
	"testing"

	"github.com/desonglll/ipa-signer/internal/infra/keychain"
)

func TestParseFindIdentityOutput_ValidAndInvalid(t *testing.T) {
	raw := `Policy: Code Signing
  Matching identities
  1) 4C38BD7EF6A4145435D31FBD165CD6B71EF526C4 "Apple Development: user@example.com (TEAM1)"
  2) AABBCCDDEEFF00112233445566778899AABBCCDD "Self Signed Cert" (CSSMERR_TP_NOT_TRUSTED)
     2 identities found

  Valid identities only
  1) 4C38BD7EF6A4145435D31FBD165CD6B71EF526C4 "Apple Development: user@example.com (TEAM1)"
     1 valid identities found
`
	got := keychain.ParseFindIdentityOutput(raw, false)
	if len(got) != 2 {
		t.Fatalf("expected 2 identities, got %d: %+v", len(got), got)
	}
	if !got[0].Valid || got[0].SHA1 != "4C38BD7EF6A4145435D31FBD165CD6B71EF526C4" {
		t.Errorf("unexpected first identity: %+v", got[0])
	}
	if got[1].Valid || got[1].StatusReason != "CSSMERR_TP_NOT_TRUSTED" {
		t.Errorf("unexpected second identity: %+v", got[1])
	}
}

func TestParseFindIdentityOutput_ValidSectionOverridesAnnotation(t *testing.T) {
	raw := `Policy: Code Signing
  Matching identities
  1) 4C38BD7EF6A4145435D31FBD165CD6B71EF526C4 "Apple Development: user@example.com (TEAM1)" (CSSMERR_TP_NOT_TRUSTED)
     1 identities found

  Valid identities only
  1) 4C38BD7EF6A4145435D31FBD165CD6B71EF526C4 "Apple Development: user@example.com (TEAM1)" (CSSMERR_TP_NOT_TRUSTED)
     1 valid identities found
`
	got := keychain.ParseFindIdentityOutput(raw, false)
	if len(got) != 1 || !got[0].Valid || got[0].StatusReason != "" {
		t.Fatalf("expected identity listed in Valid identities only to be Valid=true, got: %+v", got)
	}
}
