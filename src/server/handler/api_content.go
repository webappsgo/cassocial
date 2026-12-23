package handler

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
)

type orderedAPIField struct {
	key   string
	value orderedAPIValue
}

type orderedAPIValue struct {
	object []orderedAPIField
	array  []orderedAPIValue
	scalar any
}

type apiResponseCapture struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func newAPIResponseCapture() *apiResponseCapture {
	return &apiResponseCapture{header: make(http.Header)}
}

func (capture *apiResponseCapture) Header() http.Header { return capture.header }

func (capture *apiResponseCapture) WriteHeader(status int) {
	if capture.status == 0 {
		capture.status = status
	}
}

func (capture *apiResponseCapture) Write(body []byte) (int, error) {
	if capture.status == 0 {
		capture.status = http.StatusOK
	}
	return capture.body.Write(body)
}

func acceptsExplicit(accept, mediaType string) bool {
	for _, part := range strings.Split(accept, ",") {
		candidate, parameters, err := mime.ParseMediaType(strings.TrimSpace(part))
		if err != nil || !strings.EqualFold(candidate, mediaType) {
			continue
		}
		quality := 1.0
		if raw, ok := parameters["q"]; ok {
			quality, err = strconv.ParseFloat(raw, 64)
			if err != nil || quality <= 0 || quality > 1 {
				continue
			}
		}
		return quality > 0
	}
	return false
}

func getAPIResponseFormat(r *http.Request) string {
	if strings.HasSuffix(r.URL.Path, ".txt") {
		return "text"
	}
	accept := r.Header.Get("Accept")
	if acceptsExplicit(accept, "application/json") {
		return "json"
	}
	if acceptsExplicit(accept, "text/plain") {
		return "text"
	}
	if isNonInteractiveClient(r) || isTextBrowser(r.UserAgent()) {
		return "text"
	}
	return "json"
}

func isOurCliClient(userAgent string) bool {
	return strings.Contains(strings.ToLower(userAgent), "cassocial-cli/")
}

func isHttpTool(userAgent string) bool {
	userAgent = strings.ToLower(userAgent)
	for _, name := range []string{"curl/", "libcurl/", "wget/", "httpie/"} {
		if strings.Contains(userAgent, name) {
			return true
		}
	}
	return false
}

func isNonInteractiveClient(r *http.Request) bool {
	return isHttpTool(r.UserAgent())
}

func isTextBrowser(userAgent string) bool {
	userAgent = strings.ToLower(userAgent)
	for _, name := range []string{"lynx", "w3m", "links", "elinks"} {
		if strings.Contains(userAgent, name) {
			return true
		}
	}
	return false
}

func (rt *Router) apiContentNegotiationMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/api/") || isNonNegotiatedAPIPath(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		textPath := strings.HasSuffix(r.URL.Path, ".txt")
		format := getAPIResponseFormat(r)
		if format != "text" {
			next.ServeHTTP(w, r)
			return
		}
		request := r
		if textPath {
			clone := r.Clone(r.Context())
			urlCopy := *r.URL
			urlCopy.Path = strings.TrimSuffix(r.URL.Path, ".txt")
			urlCopy.RawPath = ""
			clone.URL = &urlCopy
			clone.Header = r.Header.Clone()
			clone.Header.Set("Accept", "text/plain")
			request = clone
		}
		route := matchRegisteredAPIRoute(rt.routeRegistry.List(), request.Method, request.URL.Path)
		if route != nil && route.Kind == routeKindInternal {
			next.ServeHTTP(w, request)
			return
		}
		if textPath && route != nil && route.Binary != "" {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte("ERROR: NOT_FOUND: route has no text representation\n"))
			return
		}
		if route != nil && route.Binary != "" && !textPath {
			next.ServeHTTP(w, request)
			return
		}
		capture := newAPIResponseCapture()
		next.ServeHTTP(capture, request)
		if capture.status == 0 {
			capture.status = http.StatusOK
		}
		contentType := strings.ToLower(strings.TrimSpace(strings.Split(capture.header.Get("Content-Type"), ";")[0]))
		if capture.status >= 200 && capture.status < 300 && contentType != "application/json" && contentType != "application/problem+json" {
			copyCapturedResponse(w, capture, capture.body.Bytes(), "")
			return
		}
		plain, ok := serializeAPIResponseText(capture.body.Bytes(), capture.status, route)
		if !ok {
			copyCapturedResponse(w, capture, capture.body.Bytes(), "")
			return
		}
		copyCapturedResponse(w, capture, plain, "text/plain; charset=utf-8")
	})
}

func isNonNegotiatedAPIPath(path string) bool {
	return path == "/api/mcp" || path == "/mcp" || strings.HasSuffix(path, "/server/mcp") ||
		path == "/api/metrics" || strings.HasPrefix(path, "/api/metrics/") || strings.Contains(path, "/server/metrics") ||
		strings.Contains(path, "/debug/")
}

func matchRegisteredAPIRoute(routes []Route, method, path string) *Route {
	if method == http.MethodHead {
		method = http.MethodGet
	}
	for index := range routes {
		route := &routes[index]
		if route.Method != method || !routePatternMatches(route.Path, path) {
			continue
		}
		return route
	}
	return nil
}

func routePatternMatches(pattern, path string) bool {
	patternParts := strings.Split(strings.Trim(pattern, "/"), "/")
	pathParts := strings.Split(strings.Trim(path, "/"), "/")
	if len(patternParts) != len(pathParts) {
		return false
	}
	for index, part := range patternParts {
		if strings.HasPrefix(part, "{") && strings.HasSuffix(part, "}") {
			if pathParts[index] == "" {
				return false
			}
			continue
		}
		if part == "*" {
			return true
		}
		if part != pathParts[index] {
			return false
		}
	}
	return true
}

func serializeAPIResponseText(raw []byte, status int, route *Route) ([]byte, bool) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	value, err := decodeOrderedAPIValue(decoder)
	if err != nil {
		return nil, false
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, false
	}
	message := "OK"
	primary := ""
	if route != nil {
		message = route.Message
		primary = route.Primary
	}
	if message == "" {
		message = "Retrieved successfully"
	}
	if value.object != nil {
		if okField, exists := orderedFieldValue(value.object, "ok"); exists {
			if ok, valid := okField.scalar.(bool); valid && !ok {
				code, _ := orderedFieldValue(value.object, "error")
				detail, _ := orderedFieldValue(value.object, "message")
				return []byte("ERROR: " + scalarText(code) + ": " + scalarText(detail) + "\n"), true
			}
			if ok, valid := okField.scalar.(bool); valid && ok {
				if messageValue, exists := orderedFieldValue(value.object, "message"); exists {
					if text, valid := messageValue.scalar.(string); valid && text != "" {
						message = text
					}
				}
				data, hasData := orderedFieldValue(value.object, "data")
				if !hasData {
					return []byte("OK: " + safeText(message) + "\n"), true
				}
				value = data
			}
		}
	}
	if primary != "" && value.object != nil {
		if selected, exists := orderedFieldValue(value.object, primary); exists {
			return []byte(safeText(scalarText(selected)) + "\n"), true
		}
	}
	var output strings.Builder
	switch {
	case value.array != nil:
		fmt.Fprintf(&output, "OK: %d items found\n", len(value.array))
		for index, item := range value.array {
			if index > 0 && item.object != nil {
				output.WriteByte('\n')
			}
			if item.object != nil {
				writeOrderedObject(&output, item, "")
			} else {
				output.WriteString(safeText(scalarText(item)))
				output.WriteByte('\n')
			}
		}
	case value.object != nil:
		output.WriteString("OK: " + safeText(message) + "\n")
		writeOrderedObject(&output, value, "")
	default:
		output.WriteString("OK: " + safeText(message) + "\nvalue: " + safeText(scalarText(value)) + "\n")
	}
	if status >= 400 && value.object == nil {
		return nil, false
	}
	return []byte(output.String()), true
}

func decodeOrderedAPIValue(decoder *json.Decoder) (orderedAPIValue, error) {
	token, err := decoder.Token()
	if err != nil {
		return orderedAPIValue{}, err
	}
	switch value := token.(type) {
	case json.Delim:
		switch value {
		case '{':
			result := orderedAPIValue{object: make([]orderedAPIField, 0)}
			for decoder.More() {
				keyToken, err := decoder.Token()
				if err != nil {
					return orderedAPIValue{}, err
				}
				key, ok := keyToken.(string)
				if !ok {
					return orderedAPIValue{}, fmt.Errorf("JSON object key is not a string")
				}
				child, err := decodeOrderedAPIValue(decoder)
				if err != nil {
					return orderedAPIValue{}, err
				}
				result.object = append(result.object, orderedAPIField{key: key, value: child})
			}
			_, err := decoder.Token()
			return result, err
		case '[':
			result := orderedAPIValue{array: make([]orderedAPIValue, 0)}
			for decoder.More() {
				child, err := decodeOrderedAPIValue(decoder)
				if err != nil {
					return orderedAPIValue{}, err
				}
				result.array = append(result.array, child)
			}
			_, err := decoder.Token()
			return result, err
		default:
			return orderedAPIValue{}, fmt.Errorf("unexpected JSON delimiter %q", value)
		}
	default:
		return orderedAPIValue{scalar: token}, nil
	}
}

func orderedFieldValue(fields []orderedAPIField, key string) (orderedAPIValue, bool) {
	for _, field := range fields {
		if field.key == key {
			return field.value, true
		}
	}
	return orderedAPIValue{}, false
}

func writeOrderedObject(output *strings.Builder, value orderedAPIValue, prefix string) {
	for _, field := range value.object {
		key := field.key
		if prefix != "" {
			key = prefix + "." + key
		}
		if field.value.object != nil {
			writeOrderedObject(output, field.value, key)
			continue
		}
		text := scalarText(field.value)
		if field.value.array != nil {
			parts := make([]string, 0, len(field.value.array))
			for _, item := range field.value.array {
				parts = append(parts, scalarText(item))
			}
			text = strings.Join(parts, ", ")
		}
		fmt.Fprintf(output, "%s: %s\n", key, safeText(text))
	}
}

func scalarText(value orderedAPIValue) string {
	if value.array != nil {
		parts := make([]string, 0, len(value.array))
		for _, item := range value.array {
			parts = append(parts, scalarText(item))
		}
		return strings.Join(parts, ", ")
	}
	if value.object != nil {
		return ""
	}
	switch scalar := value.scalar.(type) {
	case nil:
		return "null"
	case string:
		return scalar
	case json.Number:
		return scalar.String()
	default:
		return fmt.Sprint(scalar)
	}
}

func safeText(value string) string {
	return strings.NewReplacer("\r", " ", "\n", " ").Replace(value)
}

func copyCapturedResponse(destination http.ResponseWriter, capture *apiResponseCapture, body []byte, contentType string) {
	for key, values := range capture.header {
		if strings.EqualFold(key, "Content-Length") || strings.EqualFold(key, "Content-Type") || strings.EqualFold(key, "Content-Encoding") {
			continue
		}
		for _, value := range values {
			destination.Header().Add(key, value)
		}
	}
	destination.Header().Add("Vary", "Accept")
	destination.Header().Add("Vary", "User-Agent")
	if contentType == "" {
		contentType = capture.header.Get("Content-Type")
	}
	if contentType != "" {
		destination.Header().Set("Content-Type", contentType)
	}
	destination.WriteHeader(capture.status)
	_, _ = destination.Write(body)
}
