package types

import "testing"

func TestSeverityMeetsThreshold(t *testing.T) {
	if !SeverityError.MeetsThreshold(SeverityError) {
		t.Error("error should meet error threshold")
	}
	if !SeverityError.MeetsThreshold(SeverityWarning) {
		t.Error("error should meet warning threshold")
	}
	if SeverityWarning.MeetsThreshold(SeverityError) {
		t.Error("warning should not meet error threshold")
	}
	if !SeverityWarning.MeetsThreshold(SeverityWarning) {
		t.Error("warning should meet warning threshold")
	}
}

func TestHasBlockingFindings(t *testing.T) {
	res := ScanResult{
		Findings: []Finding{
			{RuleID: "AI002", Severity: SeverityWarning, Suppressed: false},
			{RuleID: "AI001", Severity: SeverityError, Suppressed: true},
		},
	}

	if res.HasBlockingFindings(SeverityError) {
		t.Error("suppressed error and unsuppressed warning should not block at error threshold")
	}
	if !res.HasBlockingFindings(SeverityWarning) {
		t.Error("unsuppressed warning should block at warning threshold")
	}
}
