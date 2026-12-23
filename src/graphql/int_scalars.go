package graphql

import (
	"encoding/json"
	"strconv"

	graph "github.com/IodeSystems/graphql-go/v2"
	"github.com/IodeSystems/graphql-go/v2/language/ast"
)

var int64Scalar = graph.NewScalar(graph.ScalarConfig{
	Name:        "Int64",
	Description: "A signed 64-bit integer serialized as a JSON number.",
	Serialize:   serializeInt64,
	ParseValue:  serializeInt64,
	ParseLiteral: parseInt64Literal,
	AppendJSON:  appendInt64JSON,
})

var uint64Scalar = graph.NewScalar(graph.ScalarConfig{
	Name:        "UInt64",
	Description: "An unsigned 64-bit integer serialized as a JSON number.",
	Serialize:   serializeUInt64,
	ParseValue:  serializeUInt64,
	ParseLiteral: parseUInt64Literal,
	AppendJSON:  appendUInt64JSON,
})

func serializeInt64(value any) any {
	text, ok := integerText(value)
	if !ok {
		return nil
	}
	if _, err := strconv.ParseInt(text, 10, 64); err != nil {
		return nil
	}
	return json.Number(text)
}

func serializeUInt64(value any) any {
	text, ok := integerText(value)
	if !ok {
		return nil
	}
	if _, err := strconv.ParseUint(text, 10, 64); err != nil {
		return nil
	}
	return json.Number(text)
}

func integerText(value any) (string, bool) {
	switch number := value.(type) {
	case json.Number:
		return number.String(), true
	case int:
		return strconv.Itoa(number), true
	case int8:
		return strconv.FormatInt(int64(number), 10), true
	case int16:
		return strconv.FormatInt(int64(number), 10), true
	case int32:
		return strconv.FormatInt(int64(number), 10), true
	case int64:
		return strconv.FormatInt(number, 10), true
	case uint:
		return strconv.FormatUint(uint64(number), 10), true
	case uint8:
		return strconv.FormatUint(uint64(number), 10), true
	case uint16:
		return strconv.FormatUint(uint64(number), 10), true
	case uint32:
		return strconv.FormatUint(uint64(number), 10), true
	case uint64:
		return strconv.FormatUint(number, 10), true
	default:
		return "", false
	}
}

func appendInt64JSON(dst []byte, value any) []byte {
	if number, ok := serializeInt64(value).(json.Number); ok {
		return append(dst, number.String()...)
	}
	return append(dst, "null"...)
}

func appendUInt64JSON(dst []byte, value any) []byte {
	if number, ok := serializeUInt64(value).(json.Number); ok {
		return append(dst, number.String()...)
	}
	return append(dst, "null"...)
}

func parseInt64Literal(value ast.Value) any {
	integer, ok := value.(*ast.IntValue)
	if !ok {
		return nil
	}
	if _, err := strconv.ParseInt(integer.Value, 10, 64); err != nil {
		return nil
	}
	return json.Number(integer.Value)
}

func parseUInt64Literal(value ast.Value) any {
	integer, ok := value.(*ast.IntValue)
	if !ok {
		return nil
	}
	if _, err := strconv.ParseUint(integer.Value, 10, 64); err != nil {
		return nil
	}
	return json.Number(integer.Value)
}
