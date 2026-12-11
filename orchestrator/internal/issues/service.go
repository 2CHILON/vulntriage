package issues

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"regexp"
	"strings"
	"time"

	"github.com/2CHILON/vulntriage/orchestrator/internal/analysis"
	"github.com/2CHILON/vulntriage/orchestrator/internal/github"
	"github.com/2CHILON/vulntriage/orchestrator/internal/model"
	"github.com/2CHILON/vulntriage/orchestrator/internal/scoring"
)

// Store defines database access for issues.
type Store interface {
	ListCanonicalFindings(ctx context.Context, scanID string) ([]model.Finding, error)
	GetFinding(ctx context.Context, findingID string) (*model.Finding, error)
	ListFindingsByGroupID(ctx context.Context, dedupeGroupID string) ([]model.Finding, error)
	ListScoresByScan(ctx context.Context, scanID string) ([]scoring.ScoredFinding, error)
	GetAnalysis(ctx context.Context, findingID string) (*analysis.Analysis, error)
	UpsertIssueLink(ctx context.Context, repo, fingerprint string, issueNumber int, issueURL, state, bodyHash string, lastScore int, lastPriority string) error
	GetIssueLink(ctx context.Context, repo, fingerprint string) (interface{}, error)
}

// GitHubClient defines GitHub API operations.
type GitHubClient interface {
	GetRepo(repo string) (*github.Repo, error)
	ListIssues(repo, label, state string, page, perPage int) ([]github.Issue, error)
	CreateIssue(repo string, req *github.CreateIssueRequest) (int, string, error)
	UpdateIssue(repo string, issueNumber int, req *github.UpdateIssueRequest) error
}

// IssueLink represents a stored GitHub issue link.
type IssueLink struct {
	Repo         string
	Fingerprint  string
	IssueNumber  int
	IssueURL     string
	State        string
	BodyHash     string
	LastScore    int
	LastPriority string
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

// Analysis represents stored analysis data.
// FindingResult represents the result for a single finding.
type FindingResult struct {
	FindingID   string
	Fingerprint string
	Action      string
	IssueNumber int
	IssueURL    string
	Error       string
	Title       string
	Body        string
}

// Summary summarizes an IssueScan operation.
type Summary struct {
	Mode            string
	Repo            string
	Create          int
	Update          int
	Reopen          int
	Unchanged       int
	SkippedClosed   int
	SkippedLowScore int
	Deferred        int
	Failed          int
	NotAttempted    int
	StoppedReason   string
	Results         []FindingResult
	SkippedFalsePositive int
}

// Options for IssueScan.
type Options struct {
	DryRun        bool
	MinScore      int
	MaxIssues     int
	ReopenClosed  bool
	Preview       bool
	Labels        []string
	CreateDelayMs int
}

// Service manages GitHub issue creation and updates for findings.
type Service struct {
	store Store
	gh    GitHubClient
	repo  string
}

// NewService creates a new issue service.
func NewService(store Store, gh GitHubClient, repo string) *Service {
	return &Service{
		store: store,
		gh:    gh,
		repo:  repo,
	}
}

// IssueScan creates or updates GitHub issues for the highest-scored canonical findings of a scan.
func (s *Service) IssueScan(ctx context.Context, scanID string, opts Options) (*Summary, error) {
	summary := &Summary{
		Mode: "dry_run",
		Repo: s.repo,
	}

	if !opts.DryRun {
		summary.Mode = "live"
	}

	// Load scores
	scores, err := s.store.ListScoresByScan(ctx, scanID)
	if err != nil {
		return summary, fmt.Errorf("failed to load scores: %w", err)
	}

	if len(scores) == 0 {
		return summary, fmt.Errorf("no scores found for scan %s", scanID)
	}

	// Build a map of findingID -> ScoredFinding
	scoreMap := make(map[string]scoring.ScoredFinding)
	for _, sf := range scores {
		scoreMap[sf.FindingID] = sf
	}

	// Filter scores by MinScore and sort by score descending
	var ranked []scoring.ScoredFinding
	for _, sf := range scores {
		if sf.Score >= opts.MinScore {
			ranked = append(ranked, sf)
		} else {
			summary.SkippedLowScore++
		}
	}

	// Sort by score descending, then by finding ID for determinism
	sort := func(slice []scoring.ScoredFinding) {
		for i := 0; i < len(slice); i++ {
			for j := i + 1; j < len(slice); j++ {
				if slice[j].Score > slice[i].Score ||
					(slice[j].Score == slice[i].Score && slice[j].FindingID < slice[i].FindingID) {
					slice[i], slice[j] = slice[j], slice[i]
				}
			}
		}
	}
	sort(ranked)

	// Real mode: validate repo and check if public
	if !opts.DryRun {
		repo, err := s.gh.GetRepo(s.repo)
		if err != nil {
			if err.(*github.Error).Kind == github.ErrUnauthorized {
				return summary, fmt.Errorf("failed to get repository: %w", err)
			}
			return summary, fmt.Errorf("failed to get repository: %w", err)
		}

		if repo.Private == false {
			return summary, fmt.Errorf("repository is public; VulnTriage only writes issues to private repositories")
		}
	}

	// In real mode, reconcile with existing issues
	existingLinks := make(map[string]*IssueLink)
	if !opts.DryRun {
		for page := 1; page <= 5; page++ {
			issues, err := s.gh.ListIssues(s.repo, "vulntriage", "all", page, 100)
			if err != nil {
				if err.(*github.Error).Kind == github.ErrRateLimited ||
					err.(*github.Error).Kind == github.ErrUnauthorized {
					summary.StoppedReason = "rate_limited"
					break
				}
				return summary, fmt.Errorf("failed to list existing issues: %w", err)
			}

			if len(issues) == 0 {
				break
			}

			// Parse markers and adopt unknown issues
			for _, issue := range issues {
				fp := parseMarker(issue.Body)
				if fp != "" {
					existingLinks[fp] = &IssueLink{
						Repo:        s.repo,
						Fingerprint: fp,
						IssueNumber: issue.Number,
						IssueURL:    issue.URL,
						State:       issue.State,
						BodyHash:    "",
					}
				}
			}
		}
	}

	// Fingerprints cover ALL canonical findings of the scan, ordered by line, so they
	// do not depend on the score filter or the ranking order.
	allCanonical := make([]*model.Finding, 0, len(scores))
	for _, sc := range scores {
		if f, err := s.store.GetFinding(ctx, sc.FindingID); err == nil && f != nil {
			allCanonical = append(allCanonical, f)
		}
	}
	fpByFinding := FingerprintsForFindings(allCanonical)

	// Process findings in rank order
	issueCount := 0


	for _, sf := range ranked {
		// Check MaxIssues limit
		if opts.MaxIssues > 0 && issueCount >= opts.MaxIssues {
			summary.Deferred += len(ranked) - issueCount
			break
		}

		finding, err := s.store.GetFinding(ctx, sf.FindingID)
		if err != nil || finding == nil {
			summary.Failed++
			summary.Results = append(summary.Results, FindingResult{
				FindingID: sf.FindingID,
				Error:     "finding not found",
				Action:    "failed",
			})
			continue
		}

		fp, found := fpByFinding[finding.ID]
		if !found {
			fp = FingerprintWithOrdinal(finding, 0)
		}

		// A reviewer marked this finding a false positive: do not create or update an issue.
		if s.feedbackVerdict(ctx, fp) == "false_positive" {
			summary.SkippedFalsePositive++
			summary.Results = append(summary.Results, FindingResult{
				FindingID:   sf.FindingID,
				Fingerprint: fp,
				Action:      "skipped_false_positive",
			})
			continue
		}

		// Get group members
		var groupMembers []model.Finding
		if finding.DedupeGroupID != "" {
			members, err := s.store.ListFindingsByGroupID(ctx, finding.DedupeGroupID)
			if err == nil {
				// Filter out the canonical finding itself
				for _, m := range members {
					if m.ID != finding.ID {
						groupMembers = append(groupMembers, m)
					}
				}
			}
		}

		// Get analysis for context
		var provider string
		var av *AnalysisView
		analysis, _ := s.store.GetAnalysis(ctx, sf.FindingID)
		if analysis != nil {
			provider = analysis.Provider
			av = &AnalysisView{
				Status:       analysis.Status,
				Exploitable:  analysis.Exploitable,
				Confidence:   analysis.Confidence,
				Reasoning:    analysis.Reasoning,
				SuggestedFix: analysis.SuggestedFix,
				Provider:     analysis.Provider,
			}
		}

		bd, err := toBreakdown(sf.Breakdown)
		if err != nil {
			log.Printf("issues: finding=%s skipped: breakdown unreadable", sf.FindingID)
			continue
		}

		// Render the issue
		render := RenderIssue(finding, groupMembers, sf.Score, sf.Priority, bd, provider, fp, av)
		currentBodyHash := BodyHash(render.Body)

		// Determine action
		action := "create"
		existingLink := existingLinks[fp]

		if existingLink != nil {
			if existingLink.State == "open" {
				if existingLink.BodyHash != currentBodyHash {
					action = "update"
				} else {
					action = "unchanged"
				}
			} else { // closed
				if opts.ReopenClosed {
					action = "reopen"
				} else {
					action = "skipped_closed"
					summary.SkippedClosed++
					continue
				}
			}
		}

		// In dry run, don't make API calls
		if opts.DryRun {
			switch action {
			case "create":
				summary.Create++
			case "update":
				summary.Update++
			case "reopen":
				summary.Reopen++
			case "unchanged":
				summary.Unchanged++
			}

			if opts.Preview {
				summary.Results = append(summary.Results, FindingResult{
					FindingID:   sf.FindingID,
					Fingerprint: fp,
					Action:      action,
					Title:       render.Title,
					Body:        render.Body,
				})
			}
			issueCount++
			continue
		}

		// Real mode: perform the action
		var issueNumber int
		var issueURL string

		if action == "create" {
			labels := append([]string{}, opts.Labels...)
			labels = append(labels, fmt.Sprintf("priority:%s", sf.Priority))
			labels = appendIfMissing(labels, "vulntriage")

			req := &github.CreateIssueRequest{
				Title:  render.Title,
				Body:   render.Body,
				Labels: labels,
			}

			num, url, err := s.gh.CreateIssue(s.repo, req)
			if err != nil {
				if err.(*github.Error).Kind == github.ErrRateLimited ||
					err.(*github.Error).Kind == github.ErrUnauthorized {
					summary.StoppedReason = "rate_limited"
					summary.NotAttempted += len(ranked) - issueCount
					break
				}
				summary.Failed++
				summary.Results = append(summary.Results, FindingResult{
					FindingID:   sf.FindingID,
					Fingerprint: fp,
					Action:      "failed",
					Error:       fmt.Sprintf("create failed: %v", err),
				})
				continue
			}
			issueNumber = num
			issueURL = url
			summary.Create++
		} else if action == "update" || action == "reopen" {
			state := "open"
			if action == "reopen" {
				summary.Reopen++
			} else {
				summary.Update++
			}

			req := &github.UpdateIssueRequest{
				Title: &render.Title,
				Body:  &render.Body,
				State: &state,
			}

			err := s.gh.UpdateIssue(s.repo, existingLink.IssueNumber, req)
			if err != nil {
				if err.(*github.Error).Kind == github.ErrRateLimited ||
					err.(*github.Error).Kind == github.ErrUnauthorized {
					summary.StoppedReason = "rate_limited"
					summary.NotAttempted += len(ranked) - issueCount
					break
				}
				summary.Failed++
				summary.Results = append(summary.Results, FindingResult{
					FindingID:   sf.FindingID,
					Fingerprint: fp,
					Action:      "failed",
					Error:       fmt.Sprintf("update failed: %v", err),
				})
				continue
			}
			issueNumber = existingLink.IssueNumber
			issueURL = existingLink.IssueURL
		} else {
			summary.Unchanged++
		}

		// Save the link
		if issueNumber > 0 {
			s.store.UpsertIssueLink(ctx, s.repo, fp, issueNumber, issueURL, "open", currentBodyHash, sf.Score, sf.Priority)
		}

		summary.Results = append(summary.Results, FindingResult{
			FindingID:   sf.FindingID,
			Fingerprint: fp,
			Action:      action,
			IssueNumber: issueNumber,
			IssueURL:    issueURL,
		})

		issueCount++

		// Honor create delay
		if opts.CreateDelayMs > 0 && action == "create" {
			time.Sleep(time.Duration(opts.CreateDelayMs) * time.Millisecond)
		}
	}

	return summary, nil
}

// parseMarker extracts the fingerprint from an issue body marker.
func parseMarker(body string) string {
	re := regexp.MustCompile(`<!-- vulntriage:fp=([0-9a-f]{16}) -->`)
	matches := re.FindStringSubmatch(body)
	if len(matches) > 1 {
		return matches[1]
	}
	return ""
}

// getKeyForFinding computes the key for ordering ordinals.
func getKeyForFinding(f *model.Finding) string {
	if f.CVE != "" {
		return "cve:" + strings.ToUpper(f.CVE)
	}
	if f.CWE != "" {
		return "cwe:" + strings.ToUpper(f.CWE)
	}
	return "desc:" + f.Description[:min(16, len(f.Description))]
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// appendIfMissing adds a string to a slice if not already present.
func appendIfMissing(slice []string, s string) []string {
	for _, v := range slice {
		if v == s {
			return slice
		}
	}
	return append(slice, s)
}

// toBreakdown converts a stored breakdown into scoring.Breakdown. Tests pass a
// typed value; Postgres JSONB comes back as a decoded map or raw bytes.
func toBreakdown(v interface{}) (*scoring.Breakdown, error) {
	var raw []byte
	switch b := v.(type) {
	case nil:
		return nil, errors.New("missing breakdown")
	case *scoring.Breakdown:
		if b == nil {
			return nil, errors.New("missing breakdown")
		}
		return b, nil
	case scoring.Breakdown:
		return &b, nil
	case json.RawMessage:
		raw = b
	case []byte:
		raw = b
	case string:
		raw = []byte(b)
	default:
		var err error
		if raw, err = json.Marshal(v); err != nil {
			return nil, err
		}
	}
	var out scoring.Breakdown
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// feedbackReader is implemented by the real store. Fakes that lack it simply
// behave as if no feedback exists.
type feedbackReader interface {
	GetFeedback(ctx context.Context, repo, fingerprint string) (interface{}, error)
}

// feedbackVerdict returns the stored reviewer verdict for a fingerprint, or "".
func (s *Service) feedbackVerdict(ctx context.Context, fingerprint string) string {
	fr, ok := s.store.(feedbackReader)
	if !ok {
		return ""
	}
	raw, err := fr.GetFeedback(ctx, s.repo, fingerprint)
	if err != nil || raw == nil {
		return ""
	}
	b, err := json.Marshal(raw)
	if err != nil {
		return ""
	}
	var rec struct{ Verdict string }
	if json.Unmarshal(b, &rec) != nil {
		return ""
	}
	return rec.Verdict
}