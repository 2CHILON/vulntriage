package feedback

const (
	VerdictFalsePositive = "false_positive"
	VerdictConfirmed     = "confirmed"

	SourceGitHubLabel = "github_label"
	SourceManual      = "manual"

	// Default label names for GitHub sync
	DefaultFPLabel        = "false-positive"
	DefaultConfirmedLabel = "confirmed"
)

// Record represents a stored feedback record.
type Record struct {
	Repo         string
	Fingerprint  string
	Verdict      string // "false_positive" or "confirmed"
	Source       string // "github_label" or "manual"
	IssueNumber  int    // set for github_label source
	CVE          string // snapshot from finding
	CWE          string // snapshot from finding
	FileHint     string // sanitized file path, at most 60 chars
	PriorityHint string // from title parse: critical, high, medium, low, or empty
	Note         string // manual note, redacted, max 300 chars
	CreatedAt    string // RFC3339 timestamp
	UpdatedAt    string // RFC3339 timestamp
}

// SyncResult summarizes a Sync operation.
type SyncResult struct {
	IssuesScanned      int  // total issues with the label
	FalsePositive      int  // count marked false_positive
	Confirmed          int  // count marked confirmed
	Added              int  // new rows added
	Updated            int  // rows updated (verdict changed)
	Removed            int  // rows deleted (label removed)
	Conflicts          int  // issues with both FP and confirmed labels
	SkippedUnparseable int  // issues without parseable marker
	Complete           bool // true if read was error-free and complete
	ErrorMsg           string
}
