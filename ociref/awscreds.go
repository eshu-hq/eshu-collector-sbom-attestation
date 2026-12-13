// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package ociref

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/eshu-hq/eshu-collector-sbom-attestation/runtime/transport"
)

const defaultRoleSessionName = "eshu-sbom-attestation"

// containerCredentialHosts are the link-local credential endpoints the AWS
// SDKs allow over plain http (ECS task roles, EKS Pod Identity), besides
// loopback.
var containerCredentialHosts = map[string]bool{
	"169.254.170.2": true, "169.254.170.23": true, "fd00:ec2::23": true,
}

// awsCredentials resolves credentials in the AWS SDK default order this
// collector supports: explicitly configured keys, the AWS_ACCESS_KEY_ID /
// AWS_SECRET_ACCESS_KEY environment, web identity (IRSA:
// AWS_ROLE_ARN + AWS_WEB_IDENTITY_TOKEN_FILE), then container credentials
// (AWS_CONTAINER_CREDENTIALS_FULL_URI or _RELATIVE_URI). Shared config
// profiles and IMDS are not read.
func (c Client) awsCredentials(ctx context.Context, req Request, region, suffix string) (AWSCredentials, error) {
	if req.AWS.AccessKeyID != "" || req.AWS.SecretAccessKey != "" {
		if !req.AWS.complete() {
			return AWSCredentials{}, errors.New("AWS access key ID and secret access key must be configured together")
		}
		return req.AWS, nil
	}
	env := AWSCredentials{
		AccessKeyID:     strings.TrimSpace(c.getenv("AWS_ACCESS_KEY_ID")),
		SecretAccessKey: strings.TrimSpace(c.getenv("AWS_SECRET_ACCESS_KEY")),
		SessionToken:    strings.TrimSpace(c.getenv("AWS_SESSION_TOKEN")),
	}
	if env.AccessKeyID != "" || env.SecretAccessKey != "" {
		if !env.complete() {
			return AWSCredentials{}, errors.New("AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY must be set together")
		}
		return env, nil
	}
	tokenFile := strings.TrimSpace(c.getenv("AWS_WEB_IDENTITY_TOKEN_FILE"))
	roleARN := strings.TrimSpace(c.getenv("AWS_ROLE_ARN"))
	if tokenFile != "" && roleARN != "" {
		return c.webIdentityCredentials(ctx, tokenFile, roleARN, region, suffix)
	}
	full := strings.TrimSpace(c.getenv("AWS_CONTAINER_CREDENTIALS_FULL_URI"))
	if relative := strings.TrimSpace(c.getenv("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI")); full == "" && relative != "" {
		full = "http://169.254.170.2" + relative
	}
	if full != "" {
		return c.containerCredentials(ctx, full)
	}
	return AWSCredentials{}, errors.New("provider ecr found no AWS credentials (static keys, web identity, or container credentials)")
}

func (c Client) webIdentityCredentials(ctx context.Context, tokenFile, roleARN, region, suffix string) (AWSCredentials, error) {
	token, err := c.readFile(tokenFile)
	if err != nil {
		return AWSCredentials{}, errors.New("read AWS_WEB_IDENTITY_TOKEN_FILE failed")
	}
	sessionName := strings.TrimSpace(c.getenv("AWS_ROLE_SESSION_NAME"))
	if sessionName == "" {
		sessionName = defaultRoleSessionName
	}
	form := url.Values{
		"Action":           {"AssumeRoleWithWebIdentity"},
		"Version":          {"2011-06-15"},
		"RoleArn":          {roleARN},
		"RoleSessionName":  {sessionName},
		"WebIdentityToken": {strings.TrimSpace(string(token))},
	}
	endpoint := strings.TrimRight(strings.TrimSpace(c.STSEndpoint), "/")
	if endpoint == "" {
		endpoint = "https://sts." + region + "." + suffix
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint+"/", strings.NewReader(form.Encode()))
	if err != nil {
		return AWSCredentials{}, transport.HTTPError{Provider: "sts", Message: "request failed", Cause: err}
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := c.authHTTPClient().Do(req)
	if err != nil {
		return AWSCredentials{}, transport.HTTPError{Provider: "sts", Message: "request failed", Cause: err}
	}
	raw, err := readResponse(resp, "sts", maxTokenBytes)
	if err != nil {
		return AWSCredentials{}, err
	}
	var out struct {
		Credentials struct {
			AccessKeyID     string `xml:"AccessKeyId"`
			SecretAccessKey string `xml:"SecretAccessKey"`
			SessionToken    string `xml:"SessionToken"`
		} `xml:"AssumeRoleWithWebIdentityResult>Credentials"`
	}
	if err := xml.Unmarshal(raw, &out); err != nil {
		return AWSCredentials{}, transport.HTTPError{Provider: "sts", Message: "decode response", Cause: err}
	}
	creds := AWSCredentials{
		AccessKeyID:     strings.TrimSpace(out.Credentials.AccessKeyID),
		SecretAccessKey: strings.TrimSpace(out.Credentials.SecretAccessKey),
		SessionToken:    strings.TrimSpace(out.Credentials.SessionToken),
	}
	if !creds.complete() {
		return AWSCredentials{}, transport.HTTPError{Provider: "sts", Message: "response carried no credentials"}
	}
	return creds, nil
}

func (c Client) containerCredentials(ctx context.Context, rawURL string) (AWSCredentials, error) {
	endpoint, err := url.Parse(rawURL)
	if err != nil || endpoint.Host == "" || endpoint.User != nil {
		return AWSCredentials{}, errors.New("container credentials URI is not a valid URL")
	}
	secure := endpoint.Scheme == "https" || (endpoint.Scheme == "http" && allowedHTTPCredentialHost(endpoint.Hostname()))
	if !secure {
		return AWSCredentials{}, errors.New("container credentials URI must be https or a loopback/link-local http endpoint")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return AWSCredentials{}, transport.HTTPError{Provider: "aws_container_credentials", Message: "request failed", Cause: err}
	}
	authorization := strings.TrimSpace(c.getenv("AWS_CONTAINER_AUTHORIZATION_TOKEN"))
	if file := strings.TrimSpace(c.getenv("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE")); file != "" {
		token, err := c.readFile(file)
		if err != nil {
			return AWSCredentials{}, errors.New("read AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE failed")
		}
		authorization = strings.TrimSpace(string(token))
	}
	if authorization != "" {
		req.Header.Set("Authorization", authorization)
	}
	resp, err := c.authHTTPClient().Do(req)
	if err != nil {
		return AWSCredentials{}, transport.HTTPError{Provider: "aws_container_credentials", Message: "request failed", Cause: err}
	}
	raw, err := readResponse(resp, "aws_container_credentials", maxTokenBytes)
	if err != nil {
		return AWSCredentials{}, err
	}
	var out struct {
		AccessKeyID     string `json:"AccessKeyId"`
		SecretAccessKey string `json:"SecretAccessKey"`
		Token           string `json:"Token"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return AWSCredentials{}, transport.HTTPError{Provider: "aws_container_credentials", Message: "decode response", Cause: err}
	}
	creds := AWSCredentials{AccessKeyID: out.AccessKeyID, SecretAccessKey: out.SecretAccessKey, SessionToken: out.Token}
	if !creds.complete() {
		return AWSCredentials{}, transport.HTTPError{Provider: "aws_container_credentials", Message: "response carried no credentials"}
	}
	return creds, nil
}

func allowedHTTPCredentialHost(host string) bool {
	if containerCredentialHosts[strings.ToLower(host)] {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
