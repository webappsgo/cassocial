package graphql

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	graph "github.com/IodeSystems/graphql-go/v2"
)

// SchemaSDL returns the deterministic SDL for the schema bound to this handler.
func (h *Handler) SchemaSDL() (string, error) {
	if h == nil || h.schema.QueryType() == nil {
		return "", fmt.Errorf("GraphQL schema is unavailable")
	}
	names := make([]string, 0, len(h.schema.TypeMap()))
	for name := range h.schema.TypeMap() {
		if !isBuiltinGraphQLScalar(name) {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	definitions := make([]string, 0, len(names))
	for _, name := range names {
		definition, err := graphTypeSDL(h.schema.TypeMap()[name])
		if err != nil {
			return "", err
		}
		if definition != "" {
			definitions = append(definitions, definition)
		}
	}
	return strings.Join(definitions, "\n\n") + "\n", nil
}

func graphTypeSDL(value graph.Type) (string, error) {
	switch current := value.(type) {
	case *graph.Object:
		var output strings.Builder
		writeGraphDescription(&output, current.Description(), "")
		fmt.Fprintf(&output, "type %s {\n", current.Name())
		fields := current.Fields()
		names := make([]string, 0, len(fields))
		for name := range fields {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			field := fields[name]
			writeGraphDescription(&output, field.Description, "  ")
			fmt.Fprintf(&output, "  %s", name)
			arguments := append([]*graph.Argument(nil), field.Args...)
			sort.Slice(arguments, func(i, j int) bool { return arguments[i].Name() < arguments[j].Name() })
			if len(arguments) > 0 {
				output.WriteByte('(')
				for index, argument := range arguments {
					if index > 0 {
						output.WriteString(", ")
					}
					output.WriteString(argument.Name())
					output.WriteString(": ")
					output.WriteString(argument.Type.String())
				}
				output.WriteByte(')')
			}
			fmt.Fprintf(&output, ": %s\n", field.Type.String())
		}
		output.WriteByte('}')
		return output.String(), nil
	case *graph.Enum:
		var output strings.Builder
		writeGraphDescription(&output, current.Description(), "")
		fmt.Fprintf(&output, "enum %s {\n", current.Name())
		values := append([]*graph.EnumValueDefinition(nil), current.Values()...)
		sort.Slice(values, func(i, j int) bool { return values[i].Name < values[j].Name })
		for _, value := range values {
			writeGraphDescription(&output, value.Description, "  ")
			fmt.Fprintf(&output, "  %s\n", value.Name)
		}
		output.WriteByte('}')
		return output.String(), nil
	case *graph.InputObject:
		var output strings.Builder
		writeGraphDescription(&output, current.Description(), "")
		fmt.Fprintf(&output, "input %s {\n", current.Name())
		fields := current.Fields()
		names := make([]string, 0, len(fields))
		for name := range fields {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			field := fields[name]
			writeGraphDescription(&output, field.Description(), "  ")
			fmt.Fprintf(&output, "  %s: %s\n", name, field.Type.String())
		}
		output.WriteByte('}')
		return output.String(), nil
	case *graph.Scalar:
		var output strings.Builder
		writeGraphDescription(&output, current.Description(), "")
		fmt.Fprintf(&output, "scalar %s", current.Name())
		return output.String(), nil
	case *graph.Interface:
		var output strings.Builder
		writeGraphDescription(&output, current.Description(), "")
		fmt.Fprintf(&output, "interface %s {\n", current.Name())
		fields := current.Fields()
		names := make([]string, 0, len(fields))
		for name := range fields {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			field := fields[name]
			fmt.Fprintf(&output, "  %s: %s\n", name, field.Type.String())
		}
		output.WriteByte('}')
		return output.String(), nil
	case *graph.Union:
		names := make([]string, 0, len(current.Types()))
		for _, object := range current.Types() {
			names = append(names, object.Name())
		}
		sort.Strings(names)
		var output strings.Builder
		writeGraphDescription(&output, current.Description(), "")
		fmt.Fprintf(&output, "union %s = %s", current.Name(), strings.Join(names, " | "))
		return output.String(), nil
	default:
		return "", nil
	}
}

func writeGraphDescription(output *strings.Builder, description, indent string) {
	if description == "" {
		return
	}
	output.WriteString(indent)
	output.WriteString(strconv.Quote(description))
	output.WriteByte('\n')
}

func isBuiltinGraphQLScalar(name string) bool {
	switch name {
	case "String", "Int", "Float", "Boolean", "ID":
		return true
	default:
		return false
	}
}
