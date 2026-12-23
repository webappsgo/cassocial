package store

import (
	"strings"
	"testing"
)

func TestSQLServerClusterStateUpsertUsesLockedMerge(t *testing.T) {
	statement := clusterStateUpsertSQL("sqlserver")
	for _, required := range []string{"MERGE dbo.srv_cluster_state WITH (HOLDLOCK)", "ON target.[key] = source.[key]", "WHEN MATCHED THEN UPDATE", "WHEN NOT MATCHED THEN INSERT", "SYSUTCDATETIME()"} {
		if !strings.Contains(statement, required) {
			t.Errorf("SQL Server cluster-state upsert %q does not contain %q", statement, required)
		}
	}
	if strings.Contains(statement, "ON CONFLICT") || strings.Contains(statement, "ON DUPLICATE KEY") {
		t.Fatalf("SQL Server cluster-state upsert contains another dialect: %q", statement)
	}
}

func TestSQLServerClusterStateRebindPreservesMergeUpdateAction(t *testing.T) {
	db := &DB{Driver: "sqlserver"}
	statement := db.Rebind(clusterStateUpsertSQL("sqlserver"))
	if !strings.Contains(statement, "WHEN MATCHED THEN UPDATE SET value = source.value") {
		t.Fatalf("SQL Server cluster-state rebind changed the MERGE update action: %q", statement)
	}
}
