package github

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Client is a minimal GitHub REST API client.
type Client struct {
	apiURL     string
	token      string
	httpClient *http.Client
	timeout    time.Duration
	userAgent  string
}

// NewClient creates a new GitHub client.
func NewClient(apiURL, token string, timeout time.Duration) *Client {
	if apiURL == "" {
		apiURL = "https://api.github.com"
	}
	if timeout == 0 {
		timeout = 15 * time.Second
	}

	httpClient := &http.Client{
		Timeout: timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse // Do not follow redirects
		},
	}

	return &Client{
		apiURL:     strings.TrimSuffix(apiURL, "/"),
		token:      token,
		httpClient: httpClient,
		timeout:    timeout,
		userAgent:  "VulnTriage/1.0",
	}
}

// GetRepo fetches repository metadata.
func (c *Client) GetRepo(repo string) (*Repo, error) {
	url := fmt.Sprintf("%s/repos/%s", c.apiURL, repo)
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, &Error{Kind: ErrNetworkError, Message: fmt.Sprintf("failed to create request: %v", err)}
	}

	c.setHeaders(req)
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, &Error{Kind: ErrNetworkError, Message: fmt.Sprintf("request failed: %v", err)}
	}
	defer resp.Body.Close()

	if err := c.checkResponse(resp); err != nil {
		return nil, err
	}

	body, err := c.readBody(resp.Body)
	if err != nil {
		return nil, err
	}

	var r Repo
	if err := json.Unmarshal(body, &r); err != nil {
		return nil, &Error{Kind: ErrServer, Message: "failed to unmarshal repository"}
	}

	return &r, nil
}

// ListIssues fetches issues with pagination, skipping pull requests.
func (c *Client) ListIssues(repo, label, state string, page, perPage int) ([]Issue, error) {
	if page < 1 {
		page = 1
	}
	if perPage < 1 || perPage > 100 {
		perPage = 100
	}

	params := url.Values{}
	params.Set("state", state)
	params.Set("per_page", fmt.Sprintf("%d", perPage))
	params.Set("page", fmt.Sprintf("%d", page))
	if label != "" {
		params.Set("labels", label)
	}

	url := fmt.Sprintf("%s/repos/%s/issues?%s", c.apiURL, repo, params.Encode())
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, &Error{Kind: ErrNetworkError, Message: fmt.Sprintf("failed to create request: %v", err)}
	}

	c.setHeaders(req)
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, &Error{Kind: ErrNetworkError, Message: fmt.Sprintf("request failed: %v", err)}
	}
	defer resp.Body.Close()

	if err := c.checkResponse(resp); err != nil {
		return nil, err
	}

	body, err := c.readBody(resp.Body)
	if err != nil {
		return nil, err
	}

	var issues []Issue
	if err := json.Unmarshal(body, &issues); err != nil {
		return nil, &Error{Kind: ErrServer, Message: "failed to unmarshal issues"}
	}

	// Filter out pull requests (have a "pull_request" key)
	filtered := make([]Issue, 0, len(issues))
	for _, issue := range issues {
		if issue.PullRequest == nil {
			filtered = append(filtered, issue)
		}
	}

	return filtered, nil
}

// CreateIssue creates a new GitHub issue.
func (c *Client) CreateIssue(repo string, req *CreateIssueRequest) (int, string, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return 0, "", &Error{Kind: ErrValidation, Message: fmt.Sprintf("failed to marshal request: %v", err)}
	}

	url := fmt.Sprintf("%s/repos/%s/issues", c.apiURL, repo)
	httpReq, err := http.NewRequest("POST", url, bytes.NewReader(body))
	if err != nil {
		return 0, "", &Error{Kind: ErrNetworkError, Message: fmt.Sprintf("failed to create request: %v", err)}
	}

	c.setHeaders(httpReq)
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return 0, "", &Error{Kind: ErrNetworkError, Message: fmt.Sprintf("request failed: %v", err)}
	}
	defer resp.Body.Close()

	if err := c.checkResponse(resp); err != nil {
		return 0, "", err
	}

	respBody, err := c.readBody(resp.Body)
	if err != nil {
		return 0, "", err
	}

	var issue Issue
	if err := json.Unmarshal(respBody, &issue); err != nil {
		return 0, "", &Error{Kind: ErrServer, Message: "failed to unmarshal created issue"}
	}

	return issue.Number, issue.URL, nil
}

// UpdateIssue updates an existing GitHub issue.
func (c *Client) UpdateIssue(repo string, issueNumber int, req *UpdateIssueRequest) error {
	body, err := json.Marshal(req)
	if err != nil {
		return &Error{Kind: ErrValidation, Message: fmt.Sprintf("failed to marshal request: %v", err)}
	}

	url := fmt.Sprintf("%s/repos/%s/issues/%d", c.apiURL, repo, issueNumber)
	httpReq, err := http.NewRequest("PATCH", url, bytes.NewReader(body))
	if err != nil {
		return &Error{Kind: ErrNetworkError, Message: fmt.Sprintf("failed to create request: %v", err)}
	}

	c.setHeaders(httpReq)
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return &Error{Kind: ErrNetworkError, Message: fmt.Sprintf("request failed: %v", err)}
	}
	defer resp.Body.Close()

	return c.checkResponse(resp)
}

// setHeaders sets common GitHub API headers.
func (c *Client) setHeaders(req *http.Request) {
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", c.userAgent)
	if c.token != "" {
		req.Header.Set("Authorization", fmt.Sprintf("Bearer %s", c.token))
	}
}

// checkResponse checks the HTTP response status and handles errors.
func (c *Client) checkResponse(resp *http.Response) error {
	switch resp.StatusCode {
	case 200, 201, 204:
		return nil
	case 401:
		return &Error{Kind: ErrUnauthorized, Message: "authentication failed"}
	case 403:
		if resp.Header.Get("X-RateLimit-Remaining") == "0" {
			return &Error{Kind: ErrRateLimited, Message: "rate limit exceeded"}
		}
		return &Error{Kind: ErrUnauthorized, Message: "access forbidden"}
	case 404:
		return &Error{Kind: ErrNotFound, Message: "resource not found"}
	case 429:
		return &Error{Kind: ErrRateLimited, Message: "rate limit exceeded"}
	case 500, 502, 503, 504:
		return &Error{Kind: ErrServer, Message: fmt.Sprintf("server error: %d", resp.StatusCode)}
	default:
		return &Error{Kind: ErrServer, Message: fmt.Sprintf("unexpected status: %d", resp.StatusCode)}
	}
}

// readBody reads and caps the response body at 1 MiB.
func (c *Client) readBody(body io.ReadCloser) ([]byte, error) {
	limitedReader := io.LimitReader(body, 1*1024*1024)
	data, err := io.ReadAll(limitedReader)
	if err != nil {
		return nil, &Error{Kind: ErrNetworkError, Message: fmt.Sprintf("failed to read response: %v", err)}
	}
	return data, nil
}
