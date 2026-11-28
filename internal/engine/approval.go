package engine

import (
	"encoding/json"
	"time"

	"github.com/V-Sekai-fire/service-openbao-tracekit/internal/jcs"
)

// approvalState tracks a pending or resolved approval.
type approvalState struct {
	ApprovalID    string
	ToolCallID    string
	Attempt       json.Number
	Tool          string
	ArgsDigest    string
	ArgsSource    string
	RuleIDs       []string
	PolicyHash    string
	Requester     string // identity of who called approval_request
	State         string // "requested", "approved", "rejected", "consumed"
	ExpiresAt     string
	BindingDigest string
	DecisionID    string
}

// approvalRequest handles the approval_request RPC: creates an approval for an ask decision.
func (e *Engine) approvalRequest(obj map[string]any, id *Identity) ([]spec, *rpcErr) {
	if err := need(obj, "run_id", "run_token", "tool_call_id"); err != nil {
		return nil, err
	}
	r, rerr := e.runFor(obj, id)
	if rerr != nil {
		return nil, rerr
	}
	if r.closed || r.closing {
		return nil, &rpcErr{CodeInvalidRequest, "the run is closed"}
	}
	callID, _ := str(obj, "tool_call_id")
	attempt := json.Number("0")
	if a, ok := obj["attempt"].(json.Number); ok {
		attempt = a
	}

	// Look up the call - must exist and have decision "ask"
	c := r.calls[callID]
	if c == nil || c.decisionID == "" {
		return nil, &rpcErr{CodeInvalidRequest, "unknown_tool_call: no decision for this tool_call_id"}
	}
	if c.decision != "ask" {
		return nil, &rpcErr{CodeInvalidRequest, "unknown_tool_call: decision is not ask"}
	}
	if string(c.attempt) != string(attempt) {
		return nil, &rpcErr{CodeInvalidRequest, "unknown_tool_call: attempt mismatch"}
	}

	// Check if approval already exists for this call+attempt
	approvalKey := callID + ":" + string(attempt)
	if existing, ok := r.approvals[approvalKey]; ok {
		// Return existing approval info
		return nil, &rpcErr{CodeConflict, "approval already exists: " + existing.ApprovalID}
	}

	// Generate approval
	approvalID := "apr-" + e.hex32()
	expiresAt := e.Now().Add(time.Hour).UTC().Format("2006-01-02T15:04:05.000000Z")
	requester := id.Scheme + ":" + id.Subject

	// Build binding object for binding_digest
	binding := map[string]any{
		"v":               json.Number("1"),
		"approval_id":     approvalID,
		"tenant":          r.tenant,
		"run_id":          r.runID,
		"tool_call_id":    callID,
		"attempt":         attempt,
		"tool":            c.tool,
		"args_commitment": "hmac-sha256:" + c.argsDigest, // simplified; real uses salted HMAC
		"args_source":     c.argsSource,
		"policy_hash":     c.policyHash,
		"nonce":           e.hex32(),
		"expires_at":      expiresAt,
	}
	bindingBytes, _ := jcs.Canonical(binding)
	bindingDigest := "sha256:" + jcs.SHA256Hex(bindingBytes)

	// Store approval state
	approval := &approvalState{
		ApprovalID:    approvalID,
		ToolCallID:    callID,
		Attempt:       attempt,
		Tool:          c.tool,
		ArgsDigest:    c.argsDigest,
		ArgsSource:    c.argsSource,
		RuleIDs:       c.ruleIDs,
		PolicyHash:    c.policyHash,
		Requester:     requester,
		State:         "requested",
		ExpiresAt:     expiresAt,
		BindingDigest: bindingDigest,
		DecisionID:    c.decisionID,
	}

	ruleIDs := make([]any, len(c.ruleIDs))
	for i, x := range c.ruleIDs {
		ruleIDs[i] = x
	}

	recordSpec := spec{
		run: r, typ: "approval.request", source: "signer", toolCallID: callID,
		data: map[string]any{
			"approval_id":    approvalID,
			"tool_call_id":   callID,
			"rule_ids":       ruleIDs,
			"binding_digest": bindingDigest,
			"policy_hash":    c.policyHash,
			"expires_at":     expiresAt,
			"requester":      requester,
			"decision_id":    c.decisionID,
			"binding":        binding,
		},
		extra: map[string]any{"approval_id": approvalID, "tenant_attested": false},
		resp: func(runSeq int) map[string]any {
			return map[string]any{
				"approval_id": approvalID,
				"state":       "requested",
				"expires_at":  expiresAt,
			}
		},
		approvalKey:   approvalKey,
		approvalState: approval,
	}
	return []spec{recordSpec}, nil
}

// approvalDecide handles the approval_decide RPC: approves or rejects an approval.
func (e *Engine) approvalDecide(obj map[string]any, id *Identity) ([]spec, *rpcErr) {
	if err := need(obj, "approval_id", "decision"); err != nil {
		return nil, err
	}
	approvalID, _ := str(obj, "approval_id")
	decision, _ := str(obj, "decision")
	if decision != "approve" && decision != "reject" {
		return nil, &rpcErr{CodeInvalidRequest, "decision must be approve or reject"}
	}

	// Find the approval across all runs
	var r *runState
	var approval *approvalState
	var approvalKey string
	for _, run := range e.runs {
		for key, a := range run.approvals {
			if a.ApprovalID == approvalID {
				r = run
				approval = a
				approvalKey = key
				break
			}
		}
		if approval != nil {
			break
		}
	}
	if approval == nil {
		return nil, &rpcErr{CodeInvalidRequest, "approval not found"}
	}
	if r.closed {
		return nil, &rpcErr{CodeInvalidRequest, "run_closed"}
	}
	if approval.State != "requested" {
		return nil, &rpcErr{CodeConflict, "approval_not_pending: " + approval.State}
	}

	// Check expiry
	expires, _ := time.Parse("2006-01-02T15:04:05.000000Z", approval.ExpiresAt)
	if e.Now().After(expires) {
		return nil, &rpcErr{CodeConflict, "approval_expired"}
	}

	approver := id.Scheme + ":" + id.Subject
	selfApproved := approver == approval.Requester || approver == r.subject

	newState := "approved"
	if decision == "reject" {
		newState = "rejected"
	}

	recordSpec := spec{
		run: r, typ: "approval.decision", source: "signer", toolCallID: approval.ToolCallID,
		data: map[string]any{
			"approval_id":   approvalID,
			"decision":      decision,
			"approver":      approver,
			"self_approved": selfApproved,
		},
		extra: map[string]any{"approval_id": approvalID, "tenant_attested": false},
		resp: func(runSeq int) map[string]any {
			return map[string]any{
				"approval_id":   approvalID,
				"state":         newState,
				"self_approved": selfApproved,
			}
		},
		approvalKey:      approvalKey,
		approvalNewState: newState,
	}
	return []spec{recordSpec}, nil
}
