package server

import (
	"bytes"
	"encoding/json"
	"sort"
)

// HealthChecks serializes stable checks in core-before-dataset order.
type HealthChecks map[string]string

func (checks HealthChecks) MarshalJSON() ([]byte, error) {
	order := []string{"database", "cache", "disk", "scheduler", "tor", "i2p"}
	seen := make(map[string]struct{}, len(order)+len(checks))
	keys := make([]string, 0, len(checks))
	for _, key := range order {
		if _, ok := checks[key]; ok {
			keys = append(keys, key)
			seen[key] = struct{}{}
		}
	}
	var datasets []string
	for key := range checks {
		if _, ok := seen[key]; !ok {
			datasets = append(datasets, key)
		}
	}
	sort.Strings(datasets)
	keys = append(keys, datasets...)
	var output bytes.Buffer
	output.WriteByte('{')
	for index, key := range keys {
		if index > 0 {
			output.WriteByte(',')
		}
		encodedKey, err := json.Marshal(key)
		if err != nil {
			return nil, err
		}
		encodedValue, err := json.Marshal(checks[key])
		if err != nil {
			return nil, err
		}
		output.Write(encodedKey)
		output.WriteByte(':')
		output.Write(encodedValue)
	}
	output.WriteByte('}')
	return output.Bytes(), nil
}
