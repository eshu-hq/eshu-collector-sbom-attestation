// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package ociref

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

// TestSignV4MatchesAWSDocumentationVector pins the signer to the published
// AWS Signature Version 4 example (IAM ListUsers, 2015-08-30T12:36:00Z, the
// documentation's example credentials).
func TestSignV4MatchesAWSDocumentationVector(t *testing.T) {
	t.Parallel()
	req, err := http.NewRequest(http.MethodGet, "https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08", nil)
	if err != nil {
		t.Fatalf("NewRequest() error = %v", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	creds := AWSCredentials{AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"}
	signV4(req, nil, creds, "us-east-1", "iam", time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC))
	want := "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, " +
		"SignedHeaders=content-type;host;x-amz-date, " +
		"Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"
	if got := req.Header.Get("Authorization"); got != want {
		t.Fatalf("Authorization =\n%s\nwant\n%s", got, want)
	}
}

func TestSignV4SignsSessionToken(t *testing.T) {
	t.Parallel()
	req, err := http.NewRequest(http.MethodPost, "https://api.ecr.us-east-1.amazonaws.com/", nil)
	if err != nil {
		t.Fatalf("NewRequest() error = %v", err)
	}
	signV4(req, []byte("{}"), AWSCredentials{AccessKeyID: "AKID", SecretAccessKey: "secret", SessionToken: "session"},
		"us-east-1", "ecr", time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	if req.Header.Get("X-Amz-Security-Token") != "session" {
		t.Fatal("session token header not set")
	}
	if !strings.Contains(req.Header.Get("Authorization"), "SignedHeaders=host;x-amz-date;x-amz-security-token") {
		t.Fatalf("Authorization = %q, want the session token signed", req.Header.Get("Authorization"))
	}
}

func TestCanonicalQueryEncodesSpacesAndSorts(t *testing.T) {
	t.Parallel()
	got := canonicalQuery(map[string][]string{"b": {"2", "1"}, "a": {"x y"}})
	if got != "a=x%20y&b=1&b=2" {
		t.Fatalf("canonicalQuery() = %q", got)
	}
}
