// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package sigverify

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestParseTrustedRootReadsLogsAndAuthorities(t *testing.T) {
	t.Parallel()
	pki := newTestPKI(t)
	root := pki.trustedRoot(t)
	if len(root.TransparencyLogs) != 1 || len(root.CertificateAuthorities) != 1 {
		t.Fatalf("root = %+v", root)
	}
	ca := root.CertificateAuthorities[0]
	if len(ca.Roots) != 1 || len(ca.Intermediates) != 1 {
		t.Fatalf("ca roots/intermediates = %d/%d, want 1/1", len(ca.Roots), len(ca.Intermediates))
	}
	if !ca.ValidFor.Start.Equal(time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)) || !ca.ValidFor.End.IsZero() {
		t.Fatalf("ca window = %+v", ca.ValidFor)
	}
}

func TestParseTrustedRootRejectsBadInput(t *testing.T) {
	t.Parallel()
	pki := newTestPKI(t)
	mutate := func(edit func(map[string]any)) []byte {
		var doc map[string]any
		if err := json.Unmarshal(pki.trustedRootJSON(t), &doc); err != nil {
			t.Fatalf("json.Unmarshal() error = %v", err)
		}
		edit(doc)
		return mustJSON(t, doc)
	}
	cases := map[string]struct {
		raw  []byte
		want string
	}{
		"bad media type": {mutate(func(d map[string]any) { d["mediaType"] = "text/plain" }), "mediaType"},
		"log id mismatch": {mutate(func(d map[string]any) {
			d["tlogs"].([]any)[0].(map[string]any)["logId"] = map[string]any{"keyId": b64([]byte("other"))}
		}), "does not match"},
		"no self-signed root": {mutate(func(d map[string]any) {
			ca := d["certificateAuthorities"].([]any)[0].(map[string]any)
			ca["certChain"] = map[string]any{"certificates": []any{map[string]any{"rawBytes": b64(pki.intermediate.Raw)}}}
		}), "no self-signed root"},
		"bad window": {mutate(func(d map[string]any) {
			d["certificateAuthorities"].([]any)[0].(map[string]any)["validFor"] = map[string]any{"start": "yesterday"}
		}), "validFor.start"},
		"empty":    {[]byte(`{"mediaType":"application/vnd.dev.sigstore.trustedroot+json;version=0.1"}`), "no certificate authorities"},
		"not json": {[]byte(`{`), "decode"},
	}
	for name, tc := range cases {
		_, err := ParseTrustedRoot(tc.raw)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s: ParseTrustedRoot() error = %v, want %q", name, err, tc.want)
		}
	}
}

// TestVerifyKeylessRejectsCAOutsideItsWindow proves the CA validFor window is
// enforced at the logged signing time, not only the X.509 validity.
func TestVerifyKeylessRejectsCAOutsideItsWindow(t *testing.T) {
	t.Parallel()
	f := newKeylessFixture(t)
	raw := f.bundle(t, testIdentity, testIssuer, testStatement, f.signed.Add(time.Minute))
	retired := *f.policy.TrustedRoot
	retired.CertificateAuthorities = append([]CertificateAuthority(nil), retired.CertificateAuthorities...)
	retired.CertificateAuthorities[0].ValidFor.End = f.signed.Add(-time.Hour)
	policy := *f.policy
	policy.TrustedRoot = &retired
	result := Verify(mustUnwrap(t, raw), &policy)
	if result.Status != StatusFailed || !strings.Contains(result.Reason, "chain") {
		t.Fatalf("Verify(retired CA) = %+v, want failed chain", result)
	}
}

func TestWindowContains(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	if !(Window{}).Contains(at) {
		t.Fatal("open window does not contain t")
	}
	if (Window{Start: at.Add(time.Second)}).Contains(at) || (Window{End: at.Add(-time.Second)}).Contains(at) {
		t.Fatal("closed window contains an outside t")
	}
}
