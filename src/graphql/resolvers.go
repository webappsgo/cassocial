package graphql

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"sort"
	"strings"

	"github.com/IodeSystems/graphql-go/v2/gqlerrors"
	"github.com/webappsgo/cassocial/src/server"
)

type QueryResolver struct {
	api        http.Handler
	apiBase    string
	operations map[string]Operation
	fieldNames map[string]string
}

func newQueryResolver() *QueryResolver {
	return &QueryResolver{operations: map[string]Operation{}, fieldNames: map[string]string{}}
}

func (r *QueryResolver) SetOperations(api http.Handler, apiBase string, operations []Operation) error {
	if api == nil {
		return fmt.Errorf("GraphQL API router is nil")
	}
	byID, fieldNames := make(map[string]Operation), make(map[string]string)
	names := graphFieldNames(operations)
	used := map[string]bool{}
	for _, op := range operations {
		if op.Binary || op.Internal || op.ServiceAuth {
			continue
		}
		if op.ID == "" || op.Path == "" {
			return fmt.Errorf("GraphQL public read is missing its OpenAPI operationId or path")
		}
		if !strings.HasPrefix(op.Path, "/") || strings.Contains(op.Path, "..") {
			return fmt.Errorf("invalid GraphQL REST path for %s", op.ID)
		}
		if _, exists := byID[op.ID]; exists {
			return fmt.Errorf("duplicate GraphQL operation ID %q", op.ID)
		}
		name := names[op.ID]
		if used[name] {
			return fmt.Errorf("duplicate GraphQL field name %q", name)
		}
		used[name] = true
		byID[op.ID] = op
		fieldNames[op.ID] = name
	}
	r.api, r.apiBase, r.operations, r.fieldNames = api, apiBase, byID, fieldNames
	return nil
}

func (r *QueryResolver) Operations() []Operation {
	out := make([]Operation, 0, len(r.operations))
	for _, op := range r.operations {
		out = append(out, op)
	}
	return out
}

func (r *QueryResolver) resolve(ctx context.Context, operationID string, args map[string]any) (any, error) {
	op, ok := r.operations[operationID]
	if !ok {
		return nil, fmt.Errorf("unknown GraphQL read operation")
	}
	path := op.Path
	query := url.Values{}
	for _, parameter := range op.Parameters {
		value, present := args[parameter.Name]
		if !present {
			continue
		}
		text := fmt.Sprint(value)
		switch parameter.Location {
		case "path":
			placeholder := "{" + parameter.Name + "}"
			if !strings.Contains(path, placeholder) {
				return nil, fmt.Errorf("invalid path parameter metadata")
			}
			path = strings.ReplaceAll(path, placeholder, url.PathEscape(text))
		case "query":
			query.Set(parameter.Name, text)
		}
	}
	if strings.Contains(path, "{") || strings.Contains(path, "}") {
		return nil, fmt.Errorf("required path parameter is missing")
	}
	target := r.apiBase + path
	if path == "/" {
		target = r.apiBase
	}
	if op.AbsolutePath {
		target = path
	}
	if encoded := query.Encode(); encoded != "" {
		target += "?" + encoded
	}
	incoming := requestFromContext(ctx)
	restContext, cancel := context.WithCancel(context.Background())
	stopCancel := context.AfterFunc(ctx, cancel)
	defer func() {
		stopCancel()
		cancel()
	}()
	request, err := http.NewRequestWithContext(restContext, http.MethodGet, target, nil)
	if err != nil {
		return nil, fmt.Errorf("could not prepare REST read")
	}
	if incoming != nil {
		for _, header := range []string{"Accept-Language", "User-Agent"} {
			for _, value := range incoming.Header.Values(header) {
				request.Header.Add(header, value)
			}
		}
		request.RemoteAddr = incoming.RemoteAddr
		request.Host = incoming.Host
		request.TLS = incoming.TLS
		if server.IsTrustedProxyRequest(incoming) {
			for _, header := range []string{"X-Forwarded-Host", "X-Real-Host", "X-Original-Host", "X-Forwarded-Port", "X-Forwarded-Proto", "X-Forwarded-Ssl", "X-Url-Scheme", "X-Forwarded-Prefix", "X-Forwarded-Path", "X-Script-Name"} {
				for _, value := range incoming.Header.Values(header) {
					request.Header.Add(header, value)
				}
			}
		}
	}
	response := &responseCapture{header: make(http.Header)}
	r.api.ServeHTTP(response, request)
	if response.status == 0 {
		response.status = http.StatusOK
	}
	if response.status < 200 || response.status >= 300 {
		code := restErrorCode(response.body)
		if code == "" {
			code = http.StatusText(response.status)
		}
		return nil, restGraphQLError{code: code, status: response.status}
	}
	if len(response.body) == 0 {
		return json.RawMessage(`null`), nil
	}
	if op.PlainText {
		return string(response.body), nil
	}
	if !json.Valid(response.body) {
		return nil, fmt.Errorf("REST read response was not JSON")
	}
	var payload any
	decoder := json.NewDecoder(strings.NewReader(string(response.body)))
	decoder.UseNumber()
	if err := decoder.Decode(&payload); err != nil {
		return nil, fmt.Errorf("REST read response could not be decoded")
	}
	if envelope, ok := payload.(map[string]any); ok {
		if _, hasOK := envelope["ok"]; hasOK {
			payload = envelope["data"]
		}
	}
	return graphQLValue(payload, op.OutputSchema), nil
}

type restGraphQLError struct {
	code   string
	status int
}

func (e restGraphQLError) Error() string { return e.code }
func (e restGraphQLError) Extensions() map[string]interface{} {
	return map[string]interface{}{"code": e.code, "status": e.status}
}

func restErrorCode(body []byte) string {
	var payload struct {
		Error any `json:"error"`
	}
	if json.Unmarshal(body, &payload) != nil {
		return ""
	}
	switch value := payload.Error.(type) {
	case string:
		return strings.TrimSpace(value)
	case map[string]any:
		code, _ := value["code"].(string)
		return strings.TrimSpace(code)
	default:
		return ""
	}
}

func wrapRESTGraphQLError(err error) error {
	var restError restGraphQLError
	if !errors.As(err, &restError) {
		return err
	}
	return gqlerrors.NewError(restError.Error(), nil, "", nil, nil, restError)
}

func graphQLValue(value any, schema *OutputSchema) any {
	switch typed := value.(type) {
	case map[string]any:
		for _, field := range []string{"checks", "stats"} {
			values, ok := typed[field].(map[string]any)
			if !ok {
				continue
			}
			keys := make([]string, 0, len(values))
			for key := range values {
				keys = append(keys, key)
			}
			sort.Strings(keys)
			entries := make([]any, 0, len(keys))
			for _, key := range keys {
				entries = append(entries, map[string]any{"key": key, "value": values[key]})
			}
			typed[field] = entries
		}
		if schema != nil && schema.AdditionalProperties != nil {
			keys := make([]string, 0, len(typed))
			for key := range typed {
				keys = append(keys, key)
			}
			sort.Strings(keys)
			entries := make([]any, 0, len(keys))
			for _, key := range keys {
				entries = append(entries, map[string]any{"key": key, "value": graphQLValue(typed[key], schema.AdditionalProperties)})
			}
			return entries
		}
		converted := make(map[string]any, len(typed))
		for key, item := range typed {
			var propertySchema *OutputSchema
			if schema != nil {
				if property, ok := schema.Properties[key]; ok {
					propertyCopy := property
					propertySchema = &propertyCopy
				}
			}
			converted[camelGraphQLName(key)] = graphQLValue(item, propertySchema)
		}
		return converted
	case []any:
		converted := make([]any, len(typed))
		for index, item := range typed {
			converted[index] = graphQLValue(item, schemaItems(schema))
		}
		return converted
	case json.Number:
		if schema == nil || strings.EqualFold(schema.Type, "number") {
			value, err := typed.Float64()
			if err != nil {
				return nil
			}
			return value
		}
		if strings.EqualFold(schema.Type, "integer") {
			switch strings.ToLower(schema.Format) {
			case "int64", "uint64":
				return typed
			default:
				value, err := typed.Int64()
				if err != nil || value < -2147483648 || value > 2147483647 {
					return nil
				}
				return int(value)
			}
		}
		value, err := strconv.ParseFloat(typed.String(), 64)
		if err != nil {
			return nil
		}
		return value
	default:
		return value
	}
}

func schemaItems(schema *OutputSchema) *OutputSchema {
	if schema == nil || schema.Items == nil {
		return nil
	}
	return schema.Items
}

type responseCapture struct {
	header http.Header
	status int
	body   []byte
}

func (w *responseCapture) Header() http.Header { return w.header }
func (w *responseCapture) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
}
func (w *responseCapture) Write(body []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	if len(w.body)+len(body) > 4<<20 {
		return 0, fmt.Errorf("REST response exceeds GraphQL size limit")
	}
	w.body = append(w.body, body...)
	return len(body), nil
}

var _ io.Writer = (*responseCapture)(nil)
