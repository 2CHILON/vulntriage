package github

// Repo represents a GitHub repository.
type Repo struct {
	Private bool   `json:"private"`
	Name    string `json:"name"`
	Owner   struct {
		Login string `json:"login"`
	} `json:"owner"`
	FullName string `json:"full_name"`
}

// Label represents a GitHub issue label.
type Label struct {
	ID    int    `json:"id"`
	Name  string `json:"name"`
	Color string `json:"color"`
}

// Issue represents a GitHub issue.
type Issue struct {
	Number      int       `json:"number"`
	Title       string    `json:"title"`
	Body        string    `json:"body"`
	State       string    `json:"state"`
	URL         string    `json:"html_url"`
	Labels      []Label   `json:"labels"`
	PullRequest *struct{} `json:"pull_request"`
}

// CreateIssueRequest is the request body for creating an issue.
type CreateIssueRequest struct {
	Title  string   `json:"title"`
	Body   string   `json:"body"`
	Labels []string `json:"labels,omitempty"`
}

// UpdateIssueRequest is the request body for updating an issue.
type UpdateIssueRequest struct {
	Title *string `json:"title,omitempty"`
	Body  *string `json:"body,omitempty"`
	State *string `json:"state,omitempty"`
}

// Error types for safe error handling.
type Error struct {
	Kind    string
	Message string
}

// Error kind constants.
const (
	ErrUnauthorized = "unauthorized"
	ErrRateLimited  = "rate_limited"
	ErrNotFound     = "not_found"
	ErrValidation   = "validation"
	ErrServer       = "server"
	ErrNetworkError = "network_error"
)

func (e Error) Error() string {
	return e.Message
}
