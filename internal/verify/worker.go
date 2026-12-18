package verify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/exokomodo/lysis/internal/blueprints"
	"github.com/exokomodo/lysis/internal/firewall"
	"github.com/exokomodo/lysis/internal/schemas"
)

// IssueWorkContext supplies isolated Room B worktree, issue, and Organon lease context
// to Stage 5 worker callbacks.
type IssueWorkContext struct {
	Issue      schemas.Issue
	Worktree   *Worktree
	Attempt    int
	FailureCtx map[string]any
	Claim      *blueprints.NodeClaimResponse
}

// ImplementResult is returned by WorkerHandlers.Implement after editing files in a worktree.
type ImplementResult struct {
	Summary       string
	CommitMessage string
	SkipCommit    bool
	Outputs       map[string]any
}

// UnitTestResult is returned by WorkerHandlers.UnitTest after building/testing a worktree.
type UnitTestResult struct {
	Passed          bool
	CandidateCmd    []string
	Summary         string
	ErrorSummary    string
	Diagnostics     map[string]any
	FailingCriteria []string
}

// WorkerHandlers supplies the pluggable Room B implementation, unit-test, behavioral-verify,
// and review hooks driven by Stage5Worker.
type WorkerHandlers struct {
	Implement        func(ctx context.Context, wctx IssueWorkContext) (ImplementResult, error)
	UnitTest         func(ctx context.Context, wctx IssueWorkContext) (UnitTestResult, error)
	BehavioralVerify func(ctx context.Context, wctx IssueWorkContext, candidateCmd []string) (*VerificationReport, error)
	Review           func(ctx context.Context, wctx IssueWorkContext) error
}

// Stage5WorkerConfig configures a Stage 5 Room B autonomous worker driving Organon subgraphs.
type Stage5WorkerConfig struct {
	Workspace     *firewall.Workspace
	Organon       *blueprints.OrganonClient
	RunID         string
	AgentID       string
	SessionID     string
	OracleURL     string
	OracleSocket  string
	TargetCmd     []string
	Worktrees     *WorktreeManager
	Handlers      WorkerHandlers
	MaxIterations int
}

// SubgraphRunResult summarizes executing one Stage 5 sg_iss_XXXX subgraph through Organon.
type SubgraphRunResult struct {
	IssueID            string              `json:"issue_id"`
	SubgraphID         string              `json:"subgraph_id"`
	Completed          bool                `json:"completed"`
	Escalated          bool                `json:"escalated"`
	EscalationGateIDs  []string            `json:"escalation_gate_ids,omitempty"`
	RetriesTriggered   int                 `json:"retries_triggered"`
	LastTraversalCount int                 `json:"last_traversal_count"`
	LastVerification   *VerificationReport `json:"last_verification,omitempty"`
	Merge              *MergeResult        `json:"merge,omitempty"`
}

// Stage5Worker drives Stage 5 sg_iss_XXXX subgraphs (`implement -> unit_test ->
// behavioral_verify -> review_and_merge`, bounded `on_fail` retries + `escalation_gate`)
// against blueprints.OrganonClient using a fresh Room B session_id and isolated Git worktree.
type Stage5Worker struct {
	cfg       Stage5WorkerConfig
	worktrees *WorktreeManager
}

// NewStage5Worker validates cfg and constructs a Stage5Worker.
func NewStage5Worker(cfg Stage5WorkerConfig) (*Stage5Worker, error) {
	if cfg.Workspace == nil {
		return nil, errors.New("workspace is required")
	}
	if cfg.Organon == nil {
		return nil, errors.New("organon client is required")
	}
	if strings.TrimSpace(cfg.RunID) == "" {
		return nil, errors.New("organon run_id is required")
	}
	if strings.TrimSpace(cfg.SessionID) == "" {
		return nil, errors.New("fresh Room B session_id is required")
	}
	if strings.TrimSpace(cfg.AgentID) == "" {
		cfg.AgentID = "room-b-worker"
	}
	if cfg.MaxIterations <= 0 {
		cfg.MaxIterations = 32
	}

	wtm := cfg.Worktrees
	if wtm == nil {
		var err error
		wtm, err = NewWorktreeManager(cfg.Workspace)
		if err != nil {
			return nil, err
		}
	}

	return &Stage5Worker{
		cfg:       cfg,
		worktrees: wtm,
	}, nil
}

// RunIssueSubgraph drives a single Stage 5 issue subgraph (`sg_iss_XXXX`) through
// `implement -> unit_test -> behavioral_verify -> review_and_merge` until it either
// merges cleanly into `lysis/integration` or escalates to `escalation_gate`.
func (w *Stage5Worker) RunIssueSubgraph(ctx context.Context, issueID string) (*SubgraphRunResult, error) {
	iss, err := w.loadIssue(issueID)
	if err != nil {
		return nil, err
	}
	sgID := blueprints.SubgraphIDForIssue(iss)

	wt, err := w.worktrees.EnsureWorktree(ctx, iss.ID)
	if err != nil {
		return nil, fmt.Errorf("prepare worktree for %s: %w", iss.ID, err)
	}

	res := &SubgraphRunResult{
		IssueID:    iss.ID,
		SubgraphID: sgID,
	}

	var lastCandidateCmd []string
	var lastFailureCtx map[string]any
	attempt := 0

	implNode := sgID + ".implement"
	utNode := sgID + ".unit_test"
	bvNode := sgID + ".behavioral_verify"
	revNode := sgID + ".review_and_merge"

	for iter := range w.cfg.MaxIterations {
		_ = iter

		// Query ready Room B work from Organon for this subgraph.
		nextResp, err := w.cfg.Organon.GraphNextWork(ctx, blueprints.GraphNextWorkRequest{
			RunID:       w.cfg.RunID,
			AgentID:     w.cfg.AgentID,
			SessionID:   w.cfg.SessionID,
			Compartment: string(schemas.CompartmentRoomB),
			Limit:       20,
		})
		if err != nil {
			return res, fmt.Errorf("graph_next_work for %s: %w", sgID, err)
		}

		// Check whether escalation_gate opened for this subgraph.
		for _, g := range nextResp.WaitingGates {
			if g.NodeID == sgID+".escalation_gate" {
				res.Escalated = true
				res.EscalationGateIDs = append(res.EscalationGateIDs, g.GateID)
				return res, nil
			}
		}

		var target *blueprints.WorkItem
		for i := range nextResp.ReadyWork {
			wi := &nextResp.ReadyWork[i]
			switch wi.NodeID {
			case implNode, utNode, bvNode, revNode:
				target = wi
			}
			if target != nil {
				break
			}
		}
		if target == nil {
			return res, nil
		}

		claim, err := w.cfg.Organon.NodeClaim(ctx, blueprints.NodeClaimRequest{
			RunID:     w.cfg.RunID,
			NodeID:    target.NodeID,
			AgentID:   w.cfg.AgentID,
			SessionID: w.cfg.SessionID,
		})
		if err != nil {
			return res, fmt.Errorf("node_claim(%s): %w", target.NodeID, err)
		}

		failCtx := target.FailureContext
		if failCtx == nil {
			failCtx = lastFailureCtx
		}
		wctx := IssueWorkContext{
			Issue:      iss,
			Worktree:   wt,
			Attempt:    attempt,
			FailureCtx: failCtx,
			Claim:      claim,
		}

		switch target.NodeID {
		case implNode:
			attempt++
			wctx.Attempt = attempt
			_ = w.updateIssueStatus(iss.ID, "in_progress")

			var implRes ImplementResult
			if w.cfg.Handlers.Implement != nil {
				implRes, err = w.cfg.Handlers.Implement(ctx, wctx)
				if err != nil {
					failResp, fErr := w.cfg.Organon.NodeFail(ctx, blueprints.NodeFailRequest{
						RunID:        w.cfg.RunID,
						NodeID:       implNode,
						LeaseID:      claim.LeaseID,
						ErrorSummary: fmt.Sprintf("implement failed: %v", err),
						FailureClass: "implement_error",
					})
					if fErr != nil {
						return res, fmt.Errorf("node_fail(%s): %w", implNode, fErr)
					}
					w.recordFailOutcome(res, failResp)
					if failResp.BudgetExhausted || len(failResp.NewlyOpenedGates) > 0 {
						return res, nil
					}
					continue
				}
			}
			if !implRes.SkipCommit {
				commitMsg := implRes.CommitMessage
				if strings.TrimSpace(commitMsg) == "" {
					commitMsg = fmt.Sprintf("feat(%s): implement %s (attempt %d)", strings.ToLower(iss.ID), iss.Title, attempt)
				}
				if _, cErr := w.worktrees.CommitSigned(ctx, wt.Path, commitMsg); cErr != nil {
					return res, fmt.Errorf("commit worktree for %s: %w", iss.ID, cErr)
				}
			}

			pct := 100
			_, _ = w.cfg.Organon.NodeProgress(ctx, blueprints.NodeProgressRequest{
				RunID:   w.cfg.RunID,
				NodeID:  implNode,
				LeaseID: claim.LeaseID,
				Percent: &pct,
				Summary: implRes.Summary,
				Artifacts: []blueprints.ArtifactInput{
					{Kind: "git_branch", URIOrPath: wt.Branch},
				},
			})

			outputs := implRes.Outputs
			if outputs == nil {
				outputs = map[string]any{}
			}
			outputs["branch"] = wt.Branch
			outputs["worktree"] = wt.Path

			if _, err := w.cfg.Organon.NodeComplete(ctx, blueprints.NodeCompleteRequest{
				RunID:   w.cfg.RunID,
				NodeID:  implNode,
				LeaseID: claim.LeaseID,
				Summary: implRes.Summary,
				Outputs: outputs,
			}); err != nil {
				return res, fmt.Errorf("node_complete(%s): %w", implNode, err)
			}

		case utNode:
			utRes := UnitTestResult{Passed: true, Summary: "unit tests passed"}
			if w.cfg.Handlers.UnitTest != nil {
				utRes, err = w.cfg.Handlers.UnitTest(ctx, wctx)
				if err != nil {
					utRes = UnitTestResult{
						Passed:       false,
						ErrorSummary: err.Error(),
					}
				}
			}
			if len(utRes.CandidateCmd) > 0 {
				lastCandidateCmd = utRes.CandidateCmd
			}
			if !utRes.Passed {
				summary := strings.TrimSpace(utRes.ErrorSummary)
				if summary == "" {
					summary = "unit_test verification failed"
				}
				lastFailureCtx = utRes.Diagnostics
				failResp, fErr := w.cfg.Organon.NodeFail(ctx, blueprints.NodeFailRequest{
					RunID:           w.cfg.RunID,
					NodeID:          utNode,
					LeaseID:         claim.LeaseID,
					ErrorSummary:    summary,
					FailureClass:    "unit_test_failed",
					Diagnostics:     utRes.Diagnostics,
					FailingCriteria: utRes.FailingCriteria,
				})
				if fErr != nil {
					return res, fmt.Errorf("node_fail(%s): %w", utNode, fErr)
				}
				w.recordFailOutcome(res, failResp)
				if failResp.BudgetExhausted || len(failResp.NewlyOpenedGates) > 0 {
					return res, nil
				}
				continue
			}

			if _, err := w.cfg.Organon.NodeComplete(ctx, blueprints.NodeCompleteRequest{
				RunID:   w.cfg.RunID,
				NodeID:  utNode,
				LeaseID: claim.LeaseID,
				Summary: utRes.Summary,
			}); err != nil {
				return res, fmt.Errorf("node_complete(%s): %w", utNode, err)
			}

		case bvNode:
			var report *VerificationReport
			if w.cfg.Handlers.BehavioralVerify != nil {
				report, err = w.cfg.Handlers.BehavioralVerify(ctx, wctx, lastCandidateCmd)
			} else {
				report, err = Verify(ctx, VerifyOptions{
					Workspace:    w.cfg.Workspace,
					CandidateCmd: lastCandidateCmd,
					IssueID:      iss.ID,
					OracleURL:    w.cfg.OracleURL,
					OracleSocket: w.cfg.OracleSocket,
					TargetCmd:    w.cfg.TargetCmd,
				})
			}
			if err != nil {
				failResp, fErr := w.cfg.Organon.NodeFail(ctx, blueprints.NodeFailRequest{
					RunID:        w.cfg.RunID,
					NodeID:       bvNode,
					LeaseID:      claim.LeaseID,
					ErrorSummary: fmt.Sprintf("behavioral_verify execution error: %v", err),
					FailureClass: "verifier_error",
				})
				if fErr != nil {
					return res, fmt.Errorf("node_fail(%s): %w", bvNode, fErr)
				}
				w.recordFailOutcome(res, failResp)
				if failResp.BudgetExhausted || len(failResp.NewlyOpenedGates) > 0 {
					return res, nil
				}
				continue
			}

			res.LastVerification = report
			if !report.Passed {
				diagMap := report.FormatOrganonFailDiagnostics()
				lastFailureCtx = diagMap
				failResp, fErr := w.cfg.Organon.NodeFail(ctx, blueprints.NodeFailRequest{
					RunID:           w.cfg.RunID,
					NodeID:          bvNode,
					LeaseID:         claim.LeaseID,
					ErrorSummary:    report.ErrorSummary(),
					FailureClass:    "conformance_mismatch",
					Diagnostics:     diagMap,
					FailingCriteria: report.FailingCriteria(),
				})
				if fErr != nil {
					return res, fmt.Errorf("node_fail(%s): %w", bvNode, fErr)
				}
				w.recordFailOutcome(res, failResp)
				if failResp.BudgetExhausted || len(failResp.NewlyOpenedGates) > 0 {
					return res, nil
				}
				continue
			}

			if _, err := w.cfg.Organon.NodeComplete(ctx, blueprints.NodeCompleteRequest{
				RunID:   w.cfg.RunID,
				NodeID:  bvNode,
				LeaseID: claim.LeaseID,
				Summary: fmt.Sprintf("passed %d/%d conformance tests", report.PassedCount, report.Total),
				Outputs: map[string]any{
					"passed_count": report.PassedCount,
					"total":        report.Total,
				},
			}); err != nil {
				return res, fmt.Errorf("node_complete(%s): %w", bvNode, err)
			}

		case revNode:
			if w.cfg.Handlers.Review != nil {
				if revErr := w.cfg.Handlers.Review(ctx, wctx); revErr != nil {
					failResp, fErr := w.cfg.Organon.NodeFail(ctx, blueprints.NodeFailRequest{
						RunID:        w.cfg.RunID,
						NodeID:       revNode,
						LeaseID:      claim.LeaseID,
						ErrorSummary: revErr.Error(),
						FailureClass: "review_rejected",
					})
					if fErr != nil {
						return res, fmt.Errorf("node_fail(%s): %w", revNode, fErr)
					}
					w.recordFailOutcome(res, failResp)
					if failResp.BudgetExhausted || len(failResp.NewlyOpenedGates) > 0 {
						return res, nil
					}
					continue
				}
			}

			mergeRes, mergeErr := w.worktrees.MergeAndCleanup(ctx, wt, iss.OwnedPaths)
			if mergeErr != nil {
				failClass := "merge_failed"
				if errors.Is(mergeErr, ErrOutOfScopeEdit) {
					failClass = "owned_paths_violation"
				} else if errors.Is(mergeErr, ErrMissingDCO) {
					failClass = "missing_dco"
				}
				failResp, fErr := w.cfg.Organon.NodeFail(ctx, blueprints.NodeFailRequest{
					RunID:        w.cfg.RunID,
					NodeID:       revNode,
					LeaseID:      claim.LeaseID,
					ErrorSummary: mergeErr.Error(),
					FailureClass: failClass,
					Diagnostics: map[string]any{
						"issue_id":    iss.ID,
						"owned_paths": iss.OwnedPaths,
						"error":       mergeErr.Error(),
					},
				})
				if fErr != nil {
					return res, fmt.Errorf("node_fail(%s): %w", revNode, fErr)
				}
				w.recordFailOutcome(res, failResp)
				if failResp.BudgetExhausted || len(failResp.NewlyOpenedGates) > 0 {
					return res, nil
				}
				continue
			}

			res.Merge = &mergeRes
			res.Completed = true
			_ = w.updateIssueStatus(iss.ID, "done")

			_, _ = firewall.AppendLedgerEntry(w.cfg.Workspace.ProvenanceLedgerPath(), schemas.ProvenanceAuditEntry{
				Timestamp:       time.Now().UTC().Format(time.RFC3339),
				Event:           "issue_verified",
				Mode:            w.cfg.Workspace.Config.Mode,
				WorkerSessionID: w.cfg.SessionID,
				Compartment:     schemas.CompartmentRoomB,
				NodeID:          revNode,
				Metadata: map[string]any{
					"issue_id":         iss.ID,
					"branch":           mergeRes.Branch,
					"integration_head": mergeRes.IntegrationHead,
					"verified_commits": mergeRes.VerifiedCommits,
				},
			})

			if _, err := w.cfg.Organon.NodeComplete(ctx, blueprints.NodeCompleteRequest{
				RunID:   w.cfg.RunID,
				NodeID:  revNode,
				LeaseID: claim.LeaseID,
				Summary: fmt.Sprintf("merged %s into %s (%s)", mergeRes.Branch, w.worktrees.integrationBranch(), mergeRes.IntegrationHead),
				Outputs: map[string]any{
					"integration_head": mergeRes.IntegrationHead,
					"verified_commits": mergeRes.VerifiedCommits,
				},
				StateUpdates: map[string]any{
					blueprints.StateRoomBCompletedIssueIDs: []any{iss.ID},
				},
			}); err != nil {
				return res, fmt.Errorf("node_complete(%s): %w", revNode, err)
			}
			return res, nil
		}
	}

	return res, fmt.Errorf("stage 5 worker exceeded max_iterations (%d) for %s", w.cfg.MaxIterations, iss.ID)
}

func (w *Stage5Worker) recordFailOutcome(res *SubgraphRunResult, failResp *blueprints.NodeFailResponse) {
	if failResp == nil {
		return
	}
	if failResp.CycleTriggered != nil {
		res.RetriesTriggered++
		res.LastTraversalCount = failResp.CycleTriggered.TraversalCount
	}
	if failResp.BudgetExhausted || len(failResp.NewlyOpenedGates) > 0 {
		res.Escalated = true
		res.EscalationGateIDs = append(res.EscalationGateIDs, failResp.NewlyOpenedGates...)
	}
}

func (w *Stage5Worker) loadIssue(issueID string) (schemas.Issue, error) {
	issPath := filepath.Join(w.cfg.Workspace.RoomBIssuesDir(), strings.TrimSpace(issueID)+".json")
	raw, err := os.ReadFile(issPath)
	if err != nil {
		return schemas.Issue{}, fmt.Errorf("read issue %s: %w", issueID, err)
	}
	var iss schemas.Issue
	if err := json.Unmarshal(raw, &iss); err != nil {
		return schemas.Issue{}, fmt.Errorf("parse issue %s: %w", issueID, err)
	}
	return iss, nil
}

func (w *Stage5Worker) updateIssueStatus(issueID, status string) error {
	issPath := filepath.Join(w.cfg.Workspace.RoomBIssuesDir(), strings.TrimSpace(issueID)+".json")
	raw, err := os.ReadFile(issPath)
	if err != nil {
		return err
	}
	var iss schemas.Issue
	if err := json.Unmarshal(raw, &iss); err != nil {
		return err
	}
	iss.Status = status
	updated, err := json.MarshalIndent(iss, "", "  ")
	if err != nil {
		return err
	}
	updated = append(updated, '\n')
	issues, valErr := firewall.ValidateAgainstSchema(schemas.IssueSchema, updated)
	if valErr != nil || len(issues) > 0 {
		return fmt.Errorf("updated issue %s failed schema validation", issueID)
	}
	return os.WriteFile(issPath, updated, 0o644)
}
