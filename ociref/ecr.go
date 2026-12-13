// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package ociref

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strings"

	"github.com/eshu-hq/eshu-collector-sbom-attestation/runtime/transport"
)

const ecrTarget = "AmazonEC2ContainerRegistry_V20150921.GetAuthorizationToken"

var ecrHostPattern = regexp.MustCompile(`^[0-9]{12}\.dkr\.ecr(?:-fips)?\.([a-z0-9-]+)\.amazonaws\.com(\.cn)?$`)

// ecrRegion returns the region and the AWS partition DNS suffix for an ECR
// registry host, preferring an explicitly configured region.
func ecrRegion(host, configured string) (string, string, error) {
	match := ecrHostPattern.FindStringSubmatch(strings.ToLower(host))
	suffix := "amazonaws.com"
	if match != nil && match[2] != "" {
		suffix = "amazonaws.com.cn"
	}
	if region := strings.TrimSpace(configured); region != "" {
		return region, suffix, nil
	}
	if match == nil {
		return "", "", errors.New("provider ecr needs region when the registry is not an <account>.dkr.ecr.<region>.amazonaws.com host")
	}
	return match[1], suffix, nil
}

// ecrPassword calls ECR GetAuthorizationToken and returns the registry
// password half of the "AWS:<password>" token.
func (c Client) ecrPassword(ctx context.Context, host string, req Request) (string, error) {
	region, suffix, err := ecrRegion(host, req.Region)
	if err != nil {
		return "", err
	}
	creds, err := c.awsCredentials(ctx, req, region, suffix)
	if err != nil {
		return "", err
	}
	endpoint := strings.TrimRight(strings.TrimSpace(c.ECREndpoint), "/")
	if endpoint == "" {
		endpoint = "https://api.ecr." + region + "." + suffix
	}
	body := []byte("{}")
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint+"/", bytes.NewReader(body))
	if err != nil {
		return "", transport.HTTPError{Provider: "ecr", Message: "request failed", Cause: err}
	}
	httpReq.Header.Set("Content-Type", "application/x-amz-json-1.1")
	httpReq.Header.Set("X-Amz-Target", ecrTarget)
	signV4(httpReq, body, creds, region, "ecr", c.now())
	resp, err := c.authHTTPClient().Do(httpReq)
	if err != nil {
		return "", transport.HTTPError{Provider: "ecr", Message: "request failed", Cause: err}
	}
	raw, err := readResponse(resp, "ecr", maxTokenBytes)
	if err != nil {
		return "", err
	}
	var out struct {
		AuthorizationData []struct {
			AuthorizationToken string `json:"authorizationToken"`
		} `json:"authorizationData"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return "", transport.HTTPError{Provider: "ecr", Message: "decode response", Cause: err}
	}
	if len(out.AuthorizationData) == 0 {
		return "", transport.HTTPError{Provider: "ecr", Message: "authorization response carried no token"}
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(out.AuthorizationData[0].AuthorizationToken))
	if err != nil {
		return "", transport.HTTPError{Provider: "ecr", Message: "decode response", Cause: errors.New("authorization token is not base64")}
	}
	user, password, ok := strings.Cut(string(decoded), ":")
	if !ok || user != "AWS" || password == "" {
		return "", transport.HTTPError{Provider: "ecr", Message: "authorization token is not AWS:<password>"}
	}
	return password, nil
}
