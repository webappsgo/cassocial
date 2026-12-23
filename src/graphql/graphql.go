package graphql

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	graph "github.com/IodeSystems/graphql-go/v2"
	"github.com/IodeSystems/graphql-go/v2/language/ast"
	"github.com/IodeSystems/graphql-go/v2/language/parser"
)

const maxRequestBytes = 1 << 20
const maxQueryBytes = 20_000
const maxQueryDepth = 8
const maxQueryFields = 100

// Handler serves the query-only GraphQL API through the registered REST API.
type Handler struct {
	resolver            *QueryResolver
	schema              graph.Schema
	checkSchemaSnapshot bool
	snapshotMismatch    bool
}

// GraphQLRequest is the JSON request body accepted by POST GraphQL requests.
type GraphQLRequest struct {
	Query         string         `json:"query"`
	Variables     map[string]any `json:"variables,omitempty"`
	OperationName string         `json:"operationName,omitempty"`
}

// NewHandler creates a query-only GraphQL handler. SetAPIHandler supplies the
// application router after its REST routes have been registered.
func NewHandler() *Handler {
	h := &Handler{resolver: newQueryResolver()}
	h.schema, _ = buildSchemaFor(nil, h.resolver)
	return h
}

// SetAPIHandler binds GraphQL reads to the registered REST handlers. The
// operation list is the read-only, non-binary API contract from OpenAPI.
func (h *Handler) SetAPIHandler(api http.Handler, apiBase string, operations []Operation) error {
	if h == nil || h.resolver == nil {
		return errors.New("GraphQL handler is nil")
	}
	if api == nil {
		return errors.New("GraphQL API router is nil")
	}
	apiBase = strings.TrimRight(strings.TrimSpace(apiBase), "/")
	if apiBase == "" || !strings.HasPrefix(apiBase, "/api/") {
		return errors.New("GraphQL API base must be a versioned /api path")
	}
	if err := validateGraphQLOperationMetadata(operations); err != nil {
		return err
	}
	if err := h.resolver.SetOperations(api, apiBase, operations); err != nil {
		return err
	}
	schema, err := buildSchemaFor(h.resolver.Operations(), h.resolver)
	if err != nil {
		return err
	}
	h.schema = schema
	if h.checkSchemaSnapshot {
		actual, err := h.SchemaSDL()
		h.snapshotMismatch = err != nil || actual != EmbeddedSchemaSDL()
	}
	return nil
}

// RequireEmbeddedSchema checks the runtime schema against the committed snapshot.
func (h *Handler) RequireEmbeddedSchema() {
	if h == nil {
		return
	}
	h.checkSchemaSnapshot = true
	actual, err := h.SchemaSDL()
	h.snapshotMismatch = err != nil || actual != EmbeddedSchemaSDL()
}

func validateGraphQLOperationMetadata(operations []Operation) error {
	operationIDs := make(map[string]bool, len(operations))
	for _, operation := range operations {
		if operation.ID == "" {
			return errors.New("OpenAPI operation is missing its required operationId")
		}
		if operationIDs[operation.ID] {
			return fmt.Errorf("OpenAPI operationId %q is not unique", operation.ID)
		}
		operationIDs[operation.ID] = true
		if operation.Binary || operation.Internal || operation.ServiceAuth {
			continue
		}
		if !isLowerCamelOperationID(operation.ID) {
			return fmt.Errorf("GraphQL operationId %q must be lowerCamelCase", operation.ID)
		}
		arguments := make(map[string]string)
		pathParameters := make(map[string]bool)
		for _, parameter := range operation.Parameters {
			if parameter.Location != "path" && parameter.Location != "query" {
				continue
			}
			if parameter.Name == "" || parameter.Type == "" {
				return fmt.Errorf("GraphQL operation %s has a parameter without a name or schema type", operation.ID)
			}
			argument := graphName(camelGraphQLName(parameter.Name))
			if previous, exists := arguments[argument]; exists {
				return fmt.Errorf("GraphQL operation %s parameters %q and %q map to the same argument %q", operation.ID, previous, parameter.Name, argument)
			}
			arguments[argument] = parameter.Name
			if parameter.Location == "path" {
				if !parameter.Required {
					return fmt.Errorf("GraphQL operation %s path parameter %q must be required", operation.ID, parameter.Name)
				}
				if !strings.Contains(operation.Path, "{"+parameter.Name+"}") {
					return fmt.Errorf("GraphQL operation %s path parameter %q has no matching placeholder", operation.ID, parameter.Name)
				}
				pathParameters[parameter.Name] = true
			}
		}
		for remaining := operation.Path; ; {
			start := strings.IndexByte(remaining, '{')
			if start < 0 {
				if strings.Contains(remaining, "}") {
					return fmt.Errorf("GraphQL operation %s path contains an unmatched parameter delimiter", operation.ID)
				}
				break
			}
			endOffset := strings.IndexByte(remaining[start+1:], '}')
			if endOffset < 0 {
				return fmt.Errorf("GraphQL operation %s path contains an unmatched parameter delimiter", operation.ID)
			}
			name := remaining[start+1 : start+1+endOffset]
			if name == "" || !pathParameters[name] {
				return fmt.Errorf("GraphQL operation %s path placeholder %q has no matching required parameter", operation.ID, name)
			}
			remaining = remaining[start+2+endOffset:]
		}
	}
	return nil
}

func isLowerCamelOperationID(value string) bool {
	if value == "" || value[0] < 'a' || value[0] > 'z' {
		return false
	}
	for _, char := range value[1:] {
		if char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' || char >= '0' && char <= '9' {
			continue
		}
		return false
	}
	return true
}

// ServeGraphQL executes query operations over POST JSON or GET query parameters.
func (h *Handler) ServeGraphQL(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if h == nil {
		http.Error(w, "GraphQL schema unavailable", http.StatusServiceUnavailable)
		return
	}
	if h.snapshotMismatch {
		writeGraphQLError(w, http.StatusServiceUnavailable, "GraphQL schema snapshot is out of date")
		return
	}
	req, err := decodeGraphQLRequest(r)
	if err != nil {
		writeGraphQLError(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(req.Query) == "" {
		writeGraphQLError(w, http.StatusBadRequest, "Usage: send a GraphQL query in the query parameter, or POST a JSON object containing a query string.")
		return
	}
	if len(req.Query) > maxQueryBytes {
		writeGraphQLError(w, http.StatusBadRequest, "query exceeds the 20000 byte limit")
		return
	}
	if err := validateQueryComplexity(req.Query); err != nil {
		writeGraphQLError(w, http.StatusBadRequest, err.Error())
		return
	}
	ctx := context.WithValue(r.Context(), requestContextKey{}, r)
	result := graph.Do(graph.Params{Schema: h.schema, RequestString: req.Query, VariableValues: req.Variables, OperationName: req.OperationName, Context: ctx})
	writeGraphQLJSON(w, http.StatusOK, result)
}

func validateQueryComplexity(query string) error {
	document, err := parser.Parse(parser.ParseParams{Source: query, Options: parser.ParseOptions{MaxDepth: 64}})
	if err != nil {
		return errors.New("invalid GraphQL query")
	}
	fragments := make(map[string]*ast.FragmentDefinition)
	for _, definition := range document.Definitions {
		if fragment, ok := definition.(*ast.FragmentDefinition); ok && fragment.Name != nil {
			fragments[fragment.Name.Value] = fragment
		}
	}
	fields := 0
	var visit func(*ast.SelectionSet, int, map[string]bool) error
	visit = func(set *ast.SelectionSet, depth int, active map[string]bool) error {
		if set == nil {
			return nil
		}
		for _, selection := range set.Selections {
			switch item := selection.(type) {
			case *ast.Field:
				fields++
				if fields > maxQueryFields {
					return errors.New("query exceeds the 100 field limit")
				}
				if depth > maxQueryDepth {
					return errors.New("query exceeds the 8 level depth limit")
				}
				if err := visit(item.SelectionSet, depth+1, active); err != nil {
					return err
				}
			case *ast.InlineFragment:
				if err := visit(item.SelectionSet, depth, active); err != nil {
					return err
				}
			case *ast.FragmentSpread:
				if item.Name == nil {
					continue
				}
				name := item.Name.Value
				fragment := fragments[name]
				if fragment == nil || active[name] {
					continue
				}
				active[name] = true
				err := visit(fragment.SelectionSet, depth, active)
				delete(active, name)
				if err != nil {
					return err
				}
			}
		}
		return nil
	}
	for _, definition := range document.Definitions {
		operation, ok := definition.(*ast.OperationDefinition)
		if !ok {
			continue
		}
		if err := visit(operation.SelectionSet, 1, make(map[string]bool)); err != nil {
			return err
		}
	}
	return nil
}

func decodeGraphQLRequest(r *http.Request) (GraphQLRequest, error) {
	if r.Method == http.MethodGet {
		req := GraphQLRequest{Query: r.URL.Query().Get("query"), OperationName: r.URL.Query().Get("operationName")}
		if raw := r.URL.Query().Get("variables"); raw != "" {
			if len(raw) > maxRequestBytes {
				return req, errors.New("variables exceed the request size limit")
			}
			if err := json.Unmarshal([]byte(raw), &req.Variables); err != nil {
				return req, errors.New("variables must be a JSON object")
			}
		}
		return req, nil
	}
	if r.ContentLength > maxRequestBytes {
		return GraphQLRequest{}, errors.New("request body exceeds the 1 MiB limit")
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxRequestBytes+1))
	if err != nil {
		return GraphQLRequest{}, errors.New("could not read request body")
	}
	if len(body) > maxRequestBytes {
		return GraphQLRequest{}, errors.New("request body exceeds the 1 MiB limit")
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	var req GraphQLRequest
	if err := decoder.Decode(&req); err != nil {
		return req, errors.New("request body must be a GraphQL JSON object")
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return req, errors.New("request body must contain one JSON object")
	}
	return req, nil
}

func writeGraphQLError(w http.ResponseWriter, status int, message string) {
	writeGraphQLJSON(w, status, map[string]any{"errors": []map[string]string{{"message": message}}})
}

func writeGraphQLJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

type requestContextKey struct{}

func requestFromContext(ctx context.Context) *http.Request {
	r, _ := ctx.Value(requestContextKey{}).(*http.Request)
	return r
}
