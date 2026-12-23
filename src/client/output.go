package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"text/tabwriter"
)

func extractOutputFormatFlags(args []string) ([]string, string, error) {
	remaining := make([]string, 0, len(args))
	format := ""
	for i := 0; i < len(args); i++ {
		arg := args[i]
		name, value, hasValue := strings.Cut(arg, "=")
		if name != "--output" {
			remaining = append(remaining, arg)
			continue
		}
		if !hasValue {
			if i+1 >= len(args) || strings.HasPrefix(args[i+1], "-") {
				return nil, "", fmt.Errorf("%s requires a format value", name)
			}
			i++
			value = args[i]
		}
		if strings.TrimSpace(value) == "" {
			return nil, "", fmt.Errorf("%s requires a non-empty format value", name)
		}
		format = value
	}
	return remaining, format, nil
}

func formatClientResponse(body []byte, format string) (string, error) {
	var value interface{}
	if err := json.Unmarshal(body, &value); err != nil {
		return "", fmt.Errorf("decode server response: %w", err)
	}
	if envelope, ok := value.(map[string]interface{}); ok {
		if success, ok := envelope["ok"].(bool); ok && success {
			if data, exists := envelope["data"]; exists {
				value = data
			}
		}
	}
	switch format {
	case "json":
		formatted, err := json.MarshalIndent(value, "", "  ")
		if err != nil {
			return "", fmt.Errorf("format JSON response: %w", err)
		}
		return string(formatted), nil
	case "plain":
		return formatPlain(value), nil
	case "table", "":
		return formatTable(value), nil
	default:
		return "", fmt.Errorf("unsupported output format %q", format)
	}
}

func (c *client) printResponse(body []byte) error {
	formatted, err := formatClientResponse(body, c.outputFormat)
	if err != nil {
		return err
	}
	if c.colorEnabled && (c.outputFormat == "" || c.outputFormat == "table") {
		formatted = colorizeTableHeader(formatted, terminalPaletteForTheme(c.themeName, os.Getenv("COLORFGBG")).Primary)
	}
	_, err = fmt.Fprintln(os.Stdout, formatted)
	return err
}

func colorizeTableHeader(formatted, colorIndex string) string {
	separator := strings.IndexByte(formatted, '\n')
	if separator < 0 || formatted == "" {
		return formatted
	}
	return "\x1b[38;5;" + colorIndex + "m" + formatted[:separator] + "\x1b[0m" + formatted[separator:]
}

func formatTable(value interface{}) string {
	var output bytes.Buffer
	writer := tabwriter.NewWriter(&output, 0, 4, 2, ' ', 0)
	switch rows := value.(type) {
	case []interface{}:
		columns := objectColumns(rows)
		if len(columns) == 0 {
			columns = []string{"VALUE"}
		}
		writeTableRow(writer, columns)
		for _, row := range rows {
			if object, ok := row.(map[string]interface{}); ok {
				values := make([]string, len(columns))
				for i, column := range columns {
					values[i] = displayValue(object[column])
				}
				writeTableRow(writer, values)
			} else {
				writeTableRow(writer, []string{displayValue(row)})
			}
		}
	case map[string]interface{}:
		keys := sortedKeys(rows)
		writeTableRow(writer, []string{"FIELD", "VALUE"})
		for _, key := range keys {
			writeTableRow(writer, []string{key, displayValue(rows[key])})
		}
	default:
		writeTableRow(writer, []string{"VALUE"})
		writeTableRow(writer, []string{displayValue(value)})
	}
	_ = writer.Flush()
	return strings.TrimRight(output.String(), "\n")
}

func formatPlain(value interface{}) string {
	switch current := value.(type) {
	case map[string]interface{}:
		keys := sortedKeys(current)
		lines := make([]string, 0, len(keys))
		for _, key := range keys {
			lines = append(lines, key+": "+displayValue(current[key]))
		}
		return strings.Join(lines, "\n")
	case []interface{}:
		lines := make([]string, 0, len(current))
		for _, item := range current {
			lines = append(lines, "- "+displayValue(item))
		}
		return strings.Join(lines, "\n")
	default:
		return displayValue(value)
	}
}

func objectColumns(rows []interface{}) []string {
	seen := make(map[string]struct{})
	for _, row := range rows {
		if object, ok := row.(map[string]interface{}); ok {
			for key := range object {
				seen[key] = struct{}{}
			}
		}
	}
	columns := make([]string, 0, len(seen))
	for key := range seen {
		columns = append(columns, key)
	}
	sort.Strings(columns)
	return columns
}

func sortedKeys(object map[string]interface{}) []string {
	keys := make([]string, 0, len(object))
	for key := range object {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func displayValue(value interface{}) string {
	if value == nil {
		return ""
	}
	if _, ok := value.(map[string]interface{}); ok {
		encoded, _ := json.Marshal(value)
		return string(encoded)
	}
	if _, ok := value.([]interface{}); ok {
		encoded, _ := json.Marshal(value)
		return string(encoded)
	}
	return fmt.Sprint(value)
}

func writeTableRow(writer *tabwriter.Writer, values []string) {
	for index, value := range values {
		if index > 0 {
			_, _ = fmt.Fprint(writer, "\t")
		}
		_, _ = fmt.Fprint(writer, strings.ReplaceAll(strings.ReplaceAll(value, "\n", " "), "\t", " "))
	}
	_, _ = fmt.Fprintln(writer)
}
