package audit

import (
	"encoding/json"
	"testing"
)

// knownAnswerDigest is the two-extension known-answer digest from SEP #3004
// Conformance section. Reproducible from a shell: printf '%s' '<preimage>' | sha256sum
const knownAnswerDigest = "f733fed9cc757165f810b778e4baba1f51a45504988e937707aaab4361b2f064"

// knownAnswerPreimage is the exact canonical preimage from SEP #3004.
const knownAnswerPreimage = `{"event_id":"99999999-9999-9999-9999-999999999999","event_type":"tool_call","extensions":{"caller-governance":{"flagged":false,"invoked_by_principal_id":null,"purpose_declared":"reconcile June invoices","session_id":"55555555-5555-5555-5555-555555555555"},"runtime-security":{"drift_status":"confirmed","evidence_hash":"sha256:b2c547e2c8f17eafc72ef5c2d4d7b6b4d0f7437ab52bae573a9af14ff5e2d9be","policy_id":"example.org/runtime-drift@3","quarantine_decision":"quarantine","severity":"high"}},"occurred_at":"2026-06-06T12:00:00.000Z","outcome":"deferred","previous_hash":null,"principal_id":"aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa","tool_name":"export"}`

// ---------------------------------------------------------------------------
// AC-1: Core field conformance (§2.1)
// ---------------------------------------------------------------------------

func TestAC1_RecordHasRequiredCoreFields(t *testing.T) {
	rec := AuditRecord{
		EventID:      "evt-001",
		OccurredAt:   "2026-07-03T00:00:00.000Z",
		PrincipalID:  "agent-42",
		EventType:    "tool_call",
		ToolName:     StringPtr("filesystem.read"),
		Outcome:      OutcomeAllowed,
		Extensions: map[string]any{
			"admission-control": AdmissionControlExt{
				ServerID:          "gmail-mcp-server",
				ClearanceDecision: ClearanceAdmitted,
				ClearanceLevel:    StringPtr("restricted"),
				RequestedTool:     StringPtr("filesystem.read"),
			},
		},
		PreviousHash: nil,
	}

	canon, err := rec.CanonicalForm()
	if err != nil {
		t.Fatalf("AC-1: CanonicalForm failed: %v", err)
	}
	if len(canon) == 0 {
		t.Fatal("AC-1: canonical form is empty")
	}

	// Verify the canonical form is valid JSON
	var roundtrip map[string]any
	if err := json.Unmarshal(canon, &roundtrip); err != nil {
		t.Fatalf("AC-1: canonical form is not valid JSON: %v\nGot: %s", err, canon)
	}

	// Verify event_hash is excluded
	if _, ok := roundtrip["event_hash"]; ok {
		t.Fatal("AC-1: event_hash must be excluded from canonical body")
	}

	// Verify extensions keyed by type id
	ext, ok := roundtrip["extensions"].(map[string]any)
	if !ok {
		t.Fatal("AC-1: extensions must be a JSON object")
	}
	if _, ok := ext["admission-control"]; !ok {
		t.Fatal("AC-1: extensions missing admission-control key")
	}
}

// ---------------------------------------------------------------------------
// AC-2: Outcome binding — admitted → allowed
// ---------------------------------------------------------------------------

func TestAC2_AdmittedMapsToOutcomeAllowed(t *testing.T) {
	ext := AdmissionControlExt{
		ServerID:          "gmail-mcp-server",
		ClearanceDecision: ClearanceAdmitted,
	}
	outcome := ext.OutcomeForClearance()
	if outcome != OutcomeAllowed {
		t.Errorf("AC-2: admitted should map to allowed, got %s", outcome)
	}
}

// ---------------------------------------------------------------------------
// AC-3: Outcome binding — denied → denied
// ---------------------------------------------------------------------------

func TestAC3_DeniedMapsToOutcomeDenied(t *testing.T) {
	ext := AdmissionControlExt{
		ServerID:          "untrusted-server",
		ClearanceDecision: ClearanceDenied,
	}
	outcome := ext.OutcomeForClearance()
	if outcome != OutcomeDenied {
		t.Errorf("AC-3: denied should map to denied, got %s", outcome)
	}
}

// ---------------------------------------------------------------------------
// AC-4: Outcome binding — deferred → deferred
// ---------------------------------------------------------------------------

func TestAC4_DeferredMapsToOutcomeDeferred(t *testing.T) {
	ext := AdmissionControlExt{
		ServerID:          "new-server",
		ClearanceDecision: ClearanceDeferred2,
	}
	outcome := ext.OutcomeForClearance()
	if outcome != OutcomeDeferred {
		t.Errorf("AC-4: deferred should map to deferred, got %s", outcome)
	}
}

// ---------------------------------------------------------------------------
// AC-5: Outcome consistency — allowed MUST NOT carry denied clearance
// ---------------------------------------------------------------------------

func TestAC5_AllowedCannotHaveDeniedClearance(t *testing.T) {
	// Construct a record that would violate the rule
	ext := AdmissionControlExt{
		ServerID:          "server-x",
		ClearanceDecision: ClearanceDenied,
	}
	outcome := ext.OutcomeForClearance()
	if outcome == OutcomeAllowed {
		t.Fatal("AC-5: denied clearance must not produce allowed outcome")
	}

	// Verify Validate catches invalid clearance
	badExt := AdmissionControlExt{
		ServerID:          "server-x",
		ClearanceDecision: ClearanceDecision("bogus"),
	}
	if err := badExt.Validate(); err == nil {
		t.Fatal("AC-5: invalid clearance_decision should fail validation")
	}
}

// ---------------------------------------------------------------------------
// AC-6: Multi-extension composition — two extensions chain under one digest
// ---------------------------------------------------------------------------

func TestAC6_MultiExtensionChainsUnderOneDigest(t *testing.T) {
	// Build the record from the known-answer preimage
	rec := AuditRecord{
		EventID:      "99999999-9999-9999-9999-999999999999",
		OccurredAt:   "2026-06-06T12:00:00.000Z",
		PrincipalID:  "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
		EventType:    "tool_call",
		ToolName:     StringPtr("export"),
		Outcome:      OutcomeDeferred,
		PreviousHash: nil,
		Extensions: map[string]any{
			"caller-governance": map[string]any{
				"flagged":                   false,
				"invoked_by_principal_id":   nil,
				"purpose_declared":          "reconcile June invoices",
				"session_id":                "55555555-5555-5555-5555-555555555555",
			},
			"runtime-security": map[string]any{
				"drift_status":        "confirmed",
				"evidence_hash":       "sha256:b2c547e2c8f17eafc72ef5c2d4d7b6b4d0f7437ab52bae573a9af14ff5e2d9be",
				"policy_id":           "example.org/runtime-drift@3",
				"quarantine_decision": "quarantine",
				"severity":            "high",
			},
		},
	}

	canon, err := rec.CanonicalForm()
	if err != nil {
		t.Fatalf("AC-6: CanonicalForm failed: %v", err)
	}

	// Compare byte-for-byte with the known-answer preimage
	canonStr := string(canon)
	if canonStr != knownAnswerPreimage {
		t.Errorf("AC-6: canonical form mismatch")
		t.Errorf("  Got:      %s", canonStr)
		t.Errorf("  Expected: %s", knownAnswerPreimage)
	}

	// Verify the digest
	hash, err := rec.ComputeHash()
	if err != nil {
		t.Fatalf("AC-6: ComputeHash failed: %v", err)
	}
	if hash != knownAnswerDigest {
		t.Errorf("AC-6: digest mismatch\n  Got:      %s\n  Expected: %s", hash, knownAnswerDigest)
	}
}

// ---------------------------------------------------------------------------
// AC-7: Deterministic canonical form across extensions
// ---------------------------------------------------------------------------

func TestAC7_CanonicalFormIsDeterministic(t *testing.T) {
	ext := AdmissionControlExt{
		ServerID:          "test-server",
		ClearanceDecision: ClearanceAdmitted,
		ClearanceLevel:    StringPtr("medium"),
		TrustRootID:       StringPtr("root-ca-1"),
		ToolAllowlistScope: []string{"tool-a", "tool-b"},
		RequestedTool:     StringPtr("tool-a"),
	}

	rec1 := AuditRecord{
		EventID:     "evt-a",
		OccurredAt:  "2026-07-03T00:00:00.000Z",
		PrincipalID: "agent-1",
		EventType:   "tool_call",
		ToolName:    StringPtr("tool-a"),
		Outcome:     OutcomeAllowed,
		Extensions: map[string]any{
			"admission-control": ext,
		},
		PreviousHash: nil,
	}

	// Same record, same canonical bytes
	rec2 := rec1

	canon1, err := rec1.CanonicalForm()
	if err != nil {
		t.Fatalf("AC-7: first canonicalization failed: %v", err)
	}
	canon2, err := rec2.CanonicalForm()
	if err != nil {
		t.Fatalf("AC-7: second canonicalization failed: %v", err)
	}
	if string(canon1) != string(canon2) {
		t.Fatal("AC-7: same record produced different canonical bytes")
	}

	// Verify the extension validates
	if err := ext.Validate(); err != nil {
		t.Fatalf("AC-7: extension validation failed: %v", err)
	}
}

// ---------------------------------------------------------------------------
// Additional: Validate missing server_id is caught
// ---------------------------------------------------------------------------

func TestAdmissionControl_MissingServerID(t *testing.T) {
	ext := AdmissionControlExt{
		ClearanceDecision: ClearanceAdmitted,
	}
	if err := ext.Validate(); err == nil {
		t.Fatal("missing server_id should fail validation")
	}
}

// ---------------------------------------------------------------------------
// Additional: Chain verification
// ---------------------------------------------------------------------------

func TestVerifyChain_ValidChain(t *testing.T) {
	// Build a minimal 3-record chain
	var records []AuditRecord

	for i := 0; i < 3; i++ {
		rec := AuditRecord{
			EventID:     "evt-" + string(rune('a'+i)),
			OccurredAt:  "2026-07-03T00:00:00.000Z",
			PrincipalID: "agent-1",
			EventType:   "tool_call",
			ToolName:    StringPtr("test"),
			Outcome:     OutcomeAllowed,
			Extensions: map[string]any{
				"admission-control": AdmissionControlExt{
					ServerID:          "srv",
					ClearanceDecision: ClearanceAdmitted,
				},
			},
		}
		if i > 0 {
			rec.PreviousHash = StringPtr(records[i-1].EventHash)
		}

		hash, err := rec.ComputeHash()
		if err != nil {
			t.Fatalf("chain[%d]: ComputeHash failed: %v", i, err)
		}
		rec.EventHash = hash
		records = append(records, rec)
	}

	if err := VerifyChain(records); err != nil {
		t.Fatalf("valid chain should verify: %v", err)
	}
}

func TestVerifyChain_BrokenPreviousHash(t *testing.T) {
	rec1 := AuditRecord{
		EventID:     "evt-a",
		OccurredAt:  "2026-07-03T00:00:00.000Z",
		PrincipalID: "agent-1",
		EventType:   "tool_call",
		ToolName:    StringPtr("test"),
		Outcome:     OutcomeAllowed,
		Extensions: map[string]any{
			"admission-control": AdmissionControlExt{
				ServerID:          "srv",
				ClearanceDecision: ClearanceAdmitted,
			},
		},
	}
	h1, _ := rec1.ComputeHash()
	rec1.EventHash = h1

	rec2 := AuditRecord{
		EventID:      "evt-b",
		OccurredAt:   "2026-07-03T00:00:01.000Z",
		PrincipalID:  "agent-1",
		EventType:    "tool_call",
		ToolName:     StringPtr("test"),
		Outcome:      OutcomeAllowed,
		PreviousHash: StringPtr("0000000000000000000000000000000000000000000000000000000000000000"), // wrong!
		Extensions: map[string]any{
			"admission-control": AdmissionControlExt{
				ServerID:          "srv",
				ClearanceDecision: ClearanceAdmitted,
			},
		},
	}
	h2, _ := rec2.ComputeHash()
	rec2.EventHash = h2

	if err := VerifyChain([]AuditRecord{rec1, rec2}); err == nil {
		t.Fatal("broken previous_hash should fail chain verification")
	}
}
