package handler

import "testing"

func TestPublicContactCheckboxesUseSharedBooleanVocabulary(t *testing.T) {
	fields := contactFields{
		"name": "Researcher", "email": "researcher@example.invalid", "affected_component": "api",
		"severity": "high", "summary": "Validation issue", "steps_to_reproduce": "Reproduce it",
		"impact": "Impact details", "credit_preference": "no", "coordinated_disclosure": "oui", "cve_requested": "on",
	}
	if err := (&PublicContact{}).validateFields(fields, true); err != nil {
		t.Fatalf("valid security form booleans: %v", err)
	}
	if fields["coordinated_disclosure"] != "true" || fields["cve_requested"] != "true" {
		t.Fatalf("checkbox values were not normalized: %#v", fields)
	}

	fields["cve_requested"] = "maybe"
	if err := (&PublicContact{}).validateFields(fields, true); err == nil {
		t.Fatal("invalid optional checkbox value was accepted")
	}
}
