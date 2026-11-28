package github

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
)

// ValidateRepo checks if the repo string matches ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$.
func ValidateRepo(repo string) error {
	if repo == "" {
		return &Error{Kind: ErrValidation, Message: "GITHUB_REPO is required"}
	}
	pattern := regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
	if !pattern.MatchString(repo) {
		return &Error{Kind: ErrValidation, Message: fmt.Sprintf("GITHUB_REPO must match pattern ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")}
	}
	return nil
}

// ValidateAPIURL checks that the URL is https (or http for loopback).
func ValidateAPIURL(apiURL string) error {
	if apiURL == "" {
		return nil // empty is acceptable; will use default
	}
	u, err := url.Parse(apiURL)
	if err != nil {
		return &Error{Kind: ErrValidation, Message: fmt.Sprintf("GITHUB_API_URL is not a valid URL: %v", err)}
	}

	if u.Scheme != "https" && u.Scheme != "http" {
		return &Error{Kind: ErrValidation, Message: "GITHUB_API_URL must use https or http"}
	}

	// If http, only allow loopback (127.0.0.1, ::1, localhost)
	if u.Scheme == "http" {
		host := u.Hostname()
		// If Hostname() returns empty or malformed (e.g., IPv6 without brackets returns ":"), use Host directly
		if host == "" || host == ":" {
			host = u.Host
			// Remove port if present (bracketed IPv6)
			if host[0] == '[' {
				if idx := len(host) - 1; idx > 0 && host[idx] == ']' {
					host = host[1:idx]
				}
			}
		}

		// Check if it's a loopback
		isLoopback := host == "localhost" || host == "127.0.0.1" || host == "::1"
		if !isLoopback {
			// Try parsing as IP to check if it's a loopback
			if ip := net.ParseIP(host); ip != nil {
				isLoopback = ip.IsLoopback()
			}
		}

		if !isLoopback {
			return &Error{Kind: ErrValidation, Message: "http is only allowed for loopback hosts (localhost, 127.0.0.1, ::1)"}
		}
	}
	return nil
}
