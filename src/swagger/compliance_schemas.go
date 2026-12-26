package swagger

func complianceStandardUpdateSchema() Schema {
	return Schema{Type: "object", Properties: map[string]Schema{
		"standard": {Type: "string", Enum: complianceStandardIDs()},
		"enabled":  {Type: "boolean"},
	}, Required: []string{"standard", "enabled"}, DisallowAdditionalProperties: true}
}

func complianceReportCreateSchema() Schema {
	return Schema{Type: "object", Properties: map[string]Schema{
		"standard": {Type: "string", Enum: complianceStandardIDs()},
	}, DisallowAdditionalProperties: true}
}

func complianceStandardIDs() []string {
	return []string{"gdpr", "hipaa", "soc2", "pci_dss", "ccpa", "iso27001", "fedramp", "lgpd", "pipeda", "appi", "pdpa"}
}

func complianceStandardStateSchema() Schema {
	return Schema{Type: "object", Properties: map[string]Schema{
		"standard": {Type: "string", Enum: complianceStandardIDs()},
		"enabled":  {Type: "boolean"},
	}, Required: []string{"standard", "enabled"}, DisallowAdditionalProperties: true}
}

func complianceStandardsEnvelopeSchema() Schema {
	return Schema{Type: "object", Properties: map[string]Schema{
		"data": {Type: "array", Items: ptrSchema(complianceStandardStateSchema())},
	}, Required: []string{"data"}}
}

func complianceReportQueuedEnvelopeSchema() Schema {
	return Schema{Type: "object", Properties: map[string]Schema{
		"data": {Type: "object", Properties: map[string]Schema{
			"report_id": {Type: "string"},
			"state":     {Type: "string", Enum: []string{"queued", "running"}},
		}, Required: []string{"report_id"}},
	}, Required: []string{"data"}}
}

func complianceSnapshotEnvelopeSchema() Schema {
	score := Schema{Type: "object", Properties: map[string]Schema{
		"score":        {Type: "integer", Nullable: true, Minimum: 0},
		"pass":         {Type: "integer", Minimum: 0},
		"partial":      {Type: "integer", Minimum: 0},
		"fail":         {Type: "integer", Minimum: 0},
		"not_assessed": {Type: "integer", Minimum: 0},
	}, Required: []string{"score", "pass", "partial", "fail", "not_assessed"}}
	finding := Schema{Type: "object", Properties: map[string]Schema{
		"control_id":      {Type: "string"},
		"standard":        {Type: "string", Enum: complianceStandardIDs()},
		"requirement":     {Type: "string"},
		"status":          {Type: "string", Enum: []string{"partial", "fail"}},
		"severity":        {Type: "string", Enum: []string{"medium", "high"}},
		"evidence_source": {Type: "string"},
		"evidence":        {Type: "string"},
		"remediation":     {Type: "string"},
	}, Required: []string{"control_id", "standard", "requirement", "status", "severity", "evidence_source", "evidence", "remediation"}}
	snapshot := Schema{Type: "object", Properties: map[string]Schema{
		"id":           {Type: "string"},
		"generated_at": {Type: "string", Format: "date-time"},
		"standards":    {Type: "array", Items: ptrSchema(Schema{Type: "string", Enum: complianceStandardIDs()})},
		"scores":       {Type: "object", AdditionalProperties: ptrSchema(score)},
		"findings":     {Type: "array", Items: ptrSchema(finding)},
	}, Required: []string{"id", "generated_at", "standards", "scores", "findings"}}
	return Schema{Type: "object", Properties: map[string]Schema{
		"data": snapshot,
	}, Required: []string{"data"}}
}
