// Package audit implements the MCP SEP-3004 Tamper-Evident Audit Record
// Contract canonicalization and verification in Go.
//
// This reference implementation reproduces the same canonical bytes as the
// TypeScript GIF reference implementation, confirming the construction is
// language-agnostic. Cross-implementation agreement is verified by the
// two-extension known-answer digest (f733fed9...).
package audit

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// Outcome is the closed disposition vocabulary per §2.1.1.
type Outcome string

const (
	OutcomeAllowed  Outcome = "allowed"
	OutcomeDenied   Outcome = "denied"
	OutcomeDeferred Outcome = "deferred"
	OutcomeError    Outcome = "error"
)

// ClearanceDecision is the admission verdict per admission-control extension.
type ClearanceDecision string

const (
	ClearanceAdmitted  ClearanceDecision = "admitted"
	ClearanceDenied    ClearanceDecision = "denied"
	ClearanceDeferred2 ClearanceDecision = "deferred"
)

// AuditRecord represents the protected core of an audit record (§2.1).
type AuditRecord struct {
	EventID      string         `json:"event_id"`
	OccurredAt   string         `json:"occurred_at"`
	PrincipalID  string         `json:"principal_id"`
	EventType    string         `json:"event_type"`
	ToolName     *string        `json:"tool_name"`
	Outcome      Outcome        `json:"outcome"`
	Extensions   map[string]any `json:"extensions"`
	PreviousHash *string        `json:"previous_hash"`
	EventHash    string         `json:"event_hash,omitempty"`
}

// AdmissionControlExt is the admission-control extension data.
type AdmissionControlExt struct {
	ServerID           string            `json:"server_id"`
	ClearanceDecision  ClearanceDecision `json:"clearance_decision"`
	ClearanceLevel     *string           `json:"clearance_level,omitempty"`
	TrustRootID        *string           `json:"trust_root_id,omitempty"`
	AssertionURI       *string           `json:"assertion_uri,omitempty"`
	ToolAllowlistScope []string          `json:"tool_allowlist_scope,omitempty"`
	RequestedTool      *string           `json:"requested_tool,omitempty"`
	AssertionSerial    *string           `json:"assertion_serial,omitempty"`
}

// Validate returns nil if required fields are present and valid (AC-1).
func (a *AdmissionControlExt) Validate() error {
	if a.ServerID == "" {
		return fmt.Errorf("admission-control: server_id is required")
	}
	switch a.ClearanceDecision {
	case ClearanceAdmitted, ClearanceDenied, ClearanceDeferred2:
		return nil
	default:
		return fmt.Errorf("admission-control: invalid clearance_decision %q", a.ClearanceDecision)
	}
}

// OutcomeForClearance maps a clearance decision to the core outcome (§2.1.1 binding).
func (a *AdmissionControlExt) OutcomeForClearance() Outcome {
	switch a.ClearanceDecision {
	case ClearanceAdmitted:
		return OutcomeAllowed
	case ClearanceDenied:
		return OutcomeDenied
	case ClearanceDeferred2:
		return OutcomeDeferred
	default:
		return OutcomeError
	}
}

// CanonicalForm produces the deterministic canonical form per §2.3.
//
// Uses json.Marshal (sorted keys, compact output, no HTML escaping per
// SetEscapeHTML(false) on a custom encoder). Excludes event_hash from
// the protected body. String values are assumed pre-normalized (NFC, trimmed).
func (r *AuditRecord) CanonicalForm() ([]byte, error) {
	body := map[string]any{
		"event_id":      r.EventID,
		"occurred_at":   r.OccurredAt,
		"principal_id":  r.PrincipalID,
		"event_type":    r.EventType,
		"tool_name":     r.ToolName,
		"outcome":       string(r.Outcome),
		"extensions":    r.Extensions,
		"previous_hash": r.PreviousHash,
	}

	// Use json.Marshal which produces sorted keys and compact output.
	// But we need to disable HTML escaping. Use a custom approach:
	// marshal to buffer with encoder, then strip trailing newline.
	raw, err := marshalCompact(body)
	if err != nil {
		return nil, fmt.Errorf("canonicalize: %w", err)
	}
	return raw, nil
}

// marshalCompact marshals v to compact JSON with sorted keys and no HTML escaping.
func marshalCompact(v any) ([]byte, error) {
	var buf strings.Builder
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	// json.Encoder always appends a trailing newline; strip it
	raw := buf.String()
	if len(raw) > 0 && raw[len(raw)-1] == '\n' {
		raw = raw[:len(raw)-1]
	}
	return []byte(raw), nil
}

// ComputeHash computes the SHA-256 digest of the canonical form (§2.4).
func (r *AuditRecord) ComputeHash() (string, error) {
	canon, err := r.CanonicalForm()
	if err != nil {
		return "", err
	}
	h := sha256.Sum256(canon)
	return fmt.Sprintf("%x", h), nil
}

// Verify checks event_hash against recomputed canonical bytes (§2.6 step 1).
func (r *AuditRecord) Verify() error {
	computed, err := r.ComputeHash()
	if err != nil {
		return fmt.Errorf("verify: %w", err)
	}
	if computed != r.EventHash {
		return fmt.Errorf("verify: event_hash mismatch: stored=%s computed=%s", r.EventHash, computed)
	}
	return nil
}

// VerifyChain verifies a contiguous chain of records (§2.6 steps 1-2).
func VerifyChain(records []AuditRecord) error {
	for i := range records {
		if err := records[i].Verify(); err != nil {
			return fmt.Errorf("record[%d]: %w", i, err)
		}
		if i > 0 {
			prevHash := records[i-1].EventHash
			prevPtr := records[i].PreviousHash
			if prevPtr == nil || *prevPtr != prevHash {
				return fmt.Errorf("record[%d]: previous_hash chain broken: expected=%s got=%v",
					i, prevHash, prevPtr)
			}
		}
	}
	return nil
}

// FormatRFC3339Millis formats a time.Time as RFC 3339 UTC with millisecond
// precision and a literal 'Z' (§2.3 timestamp rule).
func FormatRFC3339Millis(t time.Time) string {
	return t.UTC().Format("2006-01-02T15:04:05.000Z")
}

// StringPtr returns a pointer to s.
func StringPtr(s string) *string { return &s }
