package engine

import (
	"encoding/json"
	"testing"
)

// approvalRequestFrame creates an approval_request frame
func approvalRequestFrame(runID, tok, callID string) string {
	return `{"method":"approval_request","request_id":"ar-` + callID +
		`","run_id":"` + runID + `","run_token":"` + tok + `","tool_call_id":"` + callID + `","attempt":0}`
}

// approvalDecideFrame creates an approval_decide frame
func approvalDecideFrame(approvalID, decision string) string {
	return `{"method":"approval_decide","request_id":"ad-` + approvalID +
		`","approval_id":"` + approvalID + `","decision":"` + decision + `"}`
}

// TestApprovalFlowAskRequestApproveConsume tests the full ask flow:
// decide(ask) → approval_request → approval_decide(approve) → approval_consume
func TestApprovalFlowAskRequestApproveConsume(t *testing.T) {
	r := newRig(t)
	// Policy that returns "ask" for any tool
	r.e.Policy = func(string) (string, []string) { return "ask", []string{"ASK-RULE"} }

	runID, tok := r.register(alice, "r1")

	// Step 1: decide should return "ask"
	decideResp := r.call(alice, decideFrame(runID, tok, "d1", "c1"))
	if decideResp["decision"] != "ask" {
		t.Fatalf("decide did not return ask: %v", decideResp)
	}

	// Step 2: approval_request
	reqResp := r.call(alice, approvalRequestFrame(runID, tok, "c1"))
	approvalID, ok := reqResp["approval_id"].(string)
	if !ok || approvalID == "" {
		t.Fatalf("approval_request did not return approval_id: %v", reqResp)
	}
	if reqResp["state"] != "requested" {
		t.Fatalf("approval_request state is not requested: %v", reqResp)
	}

	// Step 3: approval_decide (approve)
	decideApprovalResp := r.call(alice, approvalDecideFrame(approvalID, "approve"))
	if decideApprovalResp["state"] != "approved" {
		t.Fatalf("approval_decide did not return approved: %v", decideApprovalResp)
	}

	// Step 4: approval_consume should succeed
	consumeResp := r.call(alice, consumeFrame(runID, tok, "c1", "bash", "{}"))
	if consumeResp["ok"] != true {
		t.Fatalf("approval_consume did not return ok: %v", consumeResp)
	}
	if consumeResp["approval_id"] != approvalID {
		t.Fatalf("approval_consume did not return approval_id: %v", consumeResp)
	}
}

// TestApprovalFlowAskWithoutRequestFails tests that consume fails without approval_request
func TestApprovalFlowAskWithoutRequestFails(t *testing.T) {
	r := newRig(t)
	r.e.Policy = func(string) (string, []string) { return "ask", []string{"ASK-RULE"} }

	runID, tok := r.register(alice, "r1")

	// decide returns ask
	decideResp := r.call(alice, decideFrame(runID, tok, "d1", "c1"))
	if decideResp["decision"] != "ask" {
		t.Fatalf("decide did not return ask: %v", decideResp)
	}

	// Try to consume without approval_request - should fail
	consumeResp := r.call(alice, consumeFrame(runID, tok, "c1", "bash", "{}"))
	if consumeResp["ok"] == true {
		t.Fatalf("approval_consume should have failed without approval_request: %v", consumeResp)
	}
	if consumeRule(consumeResp) != "TK-APPROVAL-REQUIRED" {
		t.Fatalf("expected TK-APPROVAL-REQUIRED, got: %v", consumeRule(consumeResp))
	}
}

// TestApprovalFlowAskRejectFails tests that consume fails when approval is rejected
func TestApprovalFlowAskRejectFails(t *testing.T) {
	r := newRig(t)
	r.e.Policy = func(string) (string, []string) { return "ask", []string{"ASK-RULE"} }

	runID, tok := r.register(alice, "r1")
	r.call(alice, decideFrame(runID, tok, "d1", "c1"))

	// Request approval
	reqResp := r.call(alice, approvalRequestFrame(runID, tok, "c1"))
	approvalID := reqResp["approval_id"].(string)

	// Reject the approval
	decideApprovalResp := r.call(alice, approvalDecideFrame(approvalID, "reject"))
	if decideApprovalResp["state"] != "rejected" {
		t.Fatalf("approval_decide did not return rejected: %v", decideApprovalResp)
	}

	// Consume should fail
	consumeResp := r.call(alice, consumeFrame(runID, tok, "c1", "bash", "{}"))
	if consumeResp["ok"] == true {
		t.Fatalf("approval_consume should have failed after rejection: %v", consumeResp)
	}
	if consumeRule(consumeResp) != "TK-APPROVAL-REJECTED" {
		t.Fatalf("expected TK-APPROVAL-REJECTED, got: %v", consumeRule(consumeResp))
	}
}

// TestApprovalFlowAskPendingFails tests that consume fails when approval is still pending
func TestApprovalFlowAskPendingFails(t *testing.T) {
	r := newRig(t)
	r.e.Policy = func(string) (string, []string) { return "ask", []string{"ASK-RULE"} }

	runID, tok := r.register(alice, "r1")
	r.call(alice, decideFrame(runID, tok, "d1", "c1"))

	// Request approval (but don't decide)
	r.call(alice, approvalRequestFrame(runID, tok, "c1"))

	// Consume should fail because approval is still pending
	consumeResp := r.call(alice, consumeFrame(runID, tok, "c1", "bash", "{}"))
	if consumeResp["ok"] == true {
		t.Fatalf("approval_consume should have failed while pending: %v", consumeResp)
	}
	if consumeRule(consumeResp) != "TK-APPROVAL-PENDING" {
		t.Fatalf("expected TK-APPROVAL-PENDING, got: %v", consumeRule(consumeResp))
	}
}

// suppress unused
var _ = json.Number("0")
