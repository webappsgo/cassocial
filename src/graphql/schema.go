package graphql

import (
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"

	graph "github.com/IodeSystems/graphql-go/v2"
	"github.com/webappsgo/cassocial/src/server/model"
)

type publicUserProfileOutput struct {
	Username    string `json:"username"`
	DisplayName string `json:"display_name"`
	Bio         string `json:"bio"`
	AvatarURL   string `json:"avatar_url"`
	Website     string `json:"website"`
	Location    string `json:"location,omitempty"`
	Email       string `json:"email,omitempty"`
	Verified    bool   `json:"verified"`
	CreatedAt   string `json:"created_at"`
}

type autodiscoverOutput struct {
	Name            string            `json:"name"`
	Version         string            `json:"version"`
	API             map[string]string `json:"api"`
	URLs            []string          `json:"urls"`
	CLIVersions     map[string]any    `json:"cli_versions"`
	AgentVersions   map[string]any    `json:"agent_versions"`
	CLIMinVersion   string            `json:"cli_min_version,omitempty"`
	AgentMinVersion string            `json:"agent_min_version,omitempty"`
	Onion           string            `json:"onion,omitempty"`
	I2P             string            `json:"i2p,omitempty"`
}

type publicHealthProject struct {
	Name        string `json:"name"`
	Tagline     string `json:"tagline"`
	Description string `json:"description"`
}

type publicHealthBuild struct {
	Commit string `json:"commit"`
	Date   string `json:"date"`
}

type publicHealthFeature struct {
	Enabled  bool   `json:"enabled"`
	Running  bool   `json:"running"`
	State    string `json:"state"`
	Status   string `json:"status"`
	Hostname string `json:"hostname,omitempty"`
	Provider string `json:"provider,omitempty"`
}

type publicHealthFeatures struct {
	Tor       publicHealthFeature `json:"tor"`
	I2P       publicHealthFeature `json:"i2p"`
	GeoIP     string              `json:"geoip"`
	MultiUser bool                `json:"multi_user"`
}

type publicHealthCheck struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

type publicHealthStat struct {
	Key   string `json:"key"`
	Value int64  `json:"value"`
}

type publicAuthProvider struct {
	Name        string `json:"name"`
	DisplayName string `json:"display_name"`
}

type publicAuthProviders struct {
	Providers []publicAuthProvider `json:"providers"`
}

type publicHealthOutput struct {
	Project   publicHealthProject  `json:"project"`
	Status    string               `json:"status"`
	Version   string               `json:"version"`
	GoVersion string               `json:"go_version"`
	Build     publicHealthBuild    `json:"build"`
	Uptime    string               `json:"uptime"`
	Mode      string               `json:"mode"`
	Timestamp string               `json:"timestamp"`
	Cluster   map[string]any       `json:"cluster"`
	Features  publicHealthFeatures `json:"features"`
	Checks    []publicHealthCheck  `json:"checks"`
	Stats     []publicHealthStat   `json:"stats"`
}

type publicServiceCategory struct {
	Category string `json:"category"`
	Count    int    `json:"count"`
}

type publicShortlinkOutput struct {
	Code      string `json:"code"`
	URL       string `json:"url"`
	Clicks    int    `json:"clicks"`
	CreatedAt string `json:"created_at"`
}

type publicMCPTool struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

type publicMCPHelpData struct {
	Enabled bool            `json:"enabled"`
	URL     string          `json:"url"`
	Aliases []string        `json:"aliases"`
	Auth    map[string]any  `json:"auth"`
	Tools   []publicMCPTool `json:"tools"`
	Project string          `json:"project"`
}

type publicGuestPreferences struct {
	Theme string         `json:"theme"`
	Lang  string         `json:"lang"`
	Prefs map[string]any `json:"prefs"`
}

type publicGuestPreferenceDocument struct {
	Theme string         `json:"theme"`
	Lang  string         `json:"lang"`
	Prefs map[string]any `json:"prefs"`
	URL   string         `json:"url"`
	Code  string         `json:"code"`
}

type publicContactField struct {
	Name          string `json:"name"`
	Type          string `json:"type"`
	Required      bool   `json:"required"`
	MaxLength     *int   `json:"max_length"`
	RequiredWhen  any    `json:"required_when"`
	MaxLengthWhen any    `json:"max_length_when"`
}

type publicContactCaptcha struct {
	Provider    string `json:"provider"`
	ID          string `json:"captcha_id"`
	Question    string `json:"question"`
	AnswerField string `json:"answer_field"`
	Fallback    any    `json:"fallback"`
}

type publicContactData struct {
	Types       []string             `json:"types"`
	Fields      []publicContactField `json:"fields"`
	Forms       map[string]any       `json:"forms"`
	FormToken   string               `json:"form_token"`
	Captcha     publicContactCaptcha `json:"captcha"`
	SecurityURL string               `json:"security_url"`
	AbuseEmail  string               `json:"abuse_email"`
	SecurityID  string               `json:"security_id,omitempty"`
}

type publicAboutData struct {
	Title   string `json:"title"`
	Content string `json:"content"`
	Format  string `json:"format"`
}

type publicHelpPage struct {
	Title string `json:"title"`
	Path  string `json:"path"`
}

type publicHelpData struct {
	Title   string           `json:"title"`
	Content string           `json:"content"`
	Format  string           `json:"format"`
	Pages   []publicHelpPage `json:"pages"`
}

type publicPrivacySummary struct {
	DataStoredOnServer bool `json:"data_stored_on_server"`
	DataSold           bool `json:"data_sold"`
	UserControl        bool `json:"user_control"`
}

type publicPrivacyRetention struct {
	Period            string `json:"period"`
	ExportAvailable   bool   `json:"export_available"`
	DeletionAvailable bool   `json:"deletion_available"`
}

type publicPrivacyTracking struct {
	Enabled  bool   `json:"enabled"`
	Type     string `json:"type"`
	TypeName string `json:"type_name"`
}

type publicPrivacyContent struct {
	ConsentMessage string `json:"consent_message"`
	DataUsage      string `json:"data_usage"`
}

type publicPrivacyData struct {
	Summary    publicPrivacySummary   `json:"summary"`
	Cookies    map[string]any         `json:"cookies"`
	Data       map[string]any         `json:"data"`
	Tracking   publicPrivacyTracking  `json:"tracking"`
	Retention  publicPrivacyRetention `json:"retention"`
	ThirdParty any                    `json:"third_party"`
	Content    publicPrivacyContent   `json:"content"`
	CCPA       any                    `json:"ccpa,omitempty"`
}

type publicSecurityContact struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

type publicSecurityPGP struct {
	Available   bool `json:"available"`
	URL         any  `json:"url"`
	Fingerprint any  `json:"fingerprint"`
}

type publicSecurityData struct {
	Contacts  []publicSecurityContact `json:"contacts"`
	Expires   string                  `json:"expires"`
	PGP       publicSecurityPGP       `json:"pgp"`
	PolicyURL string                  `json:"policy_url"`
	ThanksURL string                  `json:"thanks_url"`
	ReportURL string                  `json:"report_url,omitempty"`
}

type publicSecurityThanksEntry struct {
	Credit   string `json:"credit"`
	Severity string `json:"severity"`
	Date     string `json:"date"`
}

type publicSecurityThanksData struct {
	Entries []publicSecurityThanksEntry `json:"entries"`
}

type publicServerDocument struct {
	Title   string `json:"title"`
	Content string `json:"content"`
	Format  string `json:"format"`
}

type publicSwaggerInfo struct {
	Title       string `json:"title"`
	Description string `json:"description"`
	Version     string `json:"version"`
	Contact     any    `json:"contact"`
	License     any    `json:"license"`
}

type publicSwaggerServer struct {
	URL         string `json:"url"`
	Description string `json:"description"`
}

type publicSwaggerDocument struct {
	OpenAPI    string                `json:"openapi"`
	Info       publicSwaggerInfo     `json:"info"`
	Servers    []publicSwaggerServer `json:"servers"`
	Paths      map[string]any        `json:"paths"`
	Components map[string]any        `json:"components"`
}

// OperationParameter describes a safe OpenAPI parameter for a GET operation.
type OperationParameter struct {
	Name     string
	Location string
	Required bool
	Type     string
}

type OutputSchema struct {
	Type                 string
	Format               string
	Properties           map[string]OutputSchema
	AdditionalProperties *OutputSchema
	Required             []string
	Items                *OutputSchema
}

// Operation is an OpenAPI GET operation eligible for GraphQL exposure.
type Operation struct {
	ID           string
	Path         string
	AbsolutePath bool
	Parameters   []OperationParameter
	Binary       bool
	Internal     bool
	ServiceAuth  bool
	OutputType   reflect.Type
	OutputSchema *OutputSchema
	PlainText    bool
}

var graphqlIdentifier = regexp.MustCompile(`[^_0-9A-Za-z]`)

func graphName(value string) string {
	name := graphqlIdentifier.ReplaceAllString(value, "_")
	if name == "" || name[0] == '_' || name[0] >= '0' && name[0] <= '9' {
		name = "op_" + name
	}
	return name
}

func strippedGraphFieldName(operationID string) string {
	if operationID == "healthCheck" {
		return "health"
	}
	for _, prefix := range []string{"get", "list", "read", "fetch"} {
		if len(operationID) > len(prefix) && strings.HasPrefix(operationID, prefix) {
			candidate := operationID[len(prefix):]
			candidate = strings.ToLower(candidate[:1]) + candidate[1:]
			return graphName(candidate)
		}
	}
	return graphName(operationID)
}

func graphFieldNames(operations []Operation) map[string]string {
	candidates := make(map[string]string, len(operations))
	counts := make(map[string]int, len(operations))
	for _, operation := range operations {
		if operation.ID == "" || operation.Path == "" || operation.Binary || operation.Internal || operation.ServiceAuth {
			continue
		}
		candidate := strippedGraphFieldName(operation.ID)
		candidates[operation.ID] = candidate
		counts[candidate]++
	}
	for id, candidate := range candidates {
		if counts[candidate] > 1 {
			candidates[id] = graphName(id)
		}
	}
	return candidates
}

func inputType(kind string) graph.Input {
	switch strings.ToLower(kind) {
	case "integer", "int":
		return graph.Int
	case "number", "float", "double":
		return graph.Float
	case "boolean", "bool":
		return graph.Boolean
	default:
		return graph.String
	}
}

func buildSchemaFor(operations []Operation, resolver *QueryResolver) (graph.Schema, error) {
	fields := graph.Fields{}
	used := map[string]bool{}
	ordered := append([]Operation(nil), operations...)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].ID < ordered[j].ID })
	fieldNames := graphFieldNames(ordered)
	for _, operation := range ordered {
		if operation.ID == "" || operation.Path == "" || operation.Binary || operation.Internal || operation.ServiceAuth {
			continue
		}
		fieldName := fieldNames[operation.ID]
		if used[fieldName] {
			return graph.Schema{}, fmt.Errorf("duplicate GraphQL field name for operation %q", operation.ID)
		}
		used[fieldName] = true
		args := graph.FieldConfigArgument{}
		parameterNames := map[string]string{}
		for _, parameter := range operation.Parameters {
			if parameter.Name == "" || parameter.Location != "path" && parameter.Location != "query" {
				continue
			}
			argName := graphName(camelGraphQLName(parameter.Name))
			if _, exists := parameterNames[argName]; exists {
				return graph.Schema{}, fmt.Errorf("duplicate GraphQL parameter name %q in %s", argName, operation.ID)
			}
			parameterNames[argName] = parameter.Name
			typeOf := inputType(parameter.Type)
			if parameter.Required {
				typeOf = graph.NewNonNull(typeOf)
			}
			args[argName] = &graph.ArgumentConfig{Type: typeOf, Description: parameter.Location + " parameter " + parameter.Name}
		}
		id := operation.ID
		var output graph.Output
		if operation.PlainText {
			output = graph.String
		}
		if operation.OutputType != nil {
			output = graphTypeForGoType(operation.OutputType, graphName(operation.ID)+"Result", map[reflect.Type]graph.Output{})
		}
		if operation.OutputSchema != nil {
			var err error
			output, err = graphTypeForOpenAPISchema(*operation.OutputSchema, graphName(operation.ID)+"Result", map[string]graph.Output{})
			if err != nil {
				return graph.Schema{}, fmt.Errorf("GraphQL output schema for %s: %w", operation.ID, err)
			}
		}
		if output == nil {
			return graph.Schema{}, fmt.Errorf("GraphQL public read %s has no selectable OpenAPI output schema", operation.ID)
		}
		fields[fieldName] = &graph.Field{
			Type:        output,
			Args:        args,
			Description: "Read-only REST operation " + operation.ID,
			Resolve: func(p graph.ResolveParams) (any, error) {
				values := map[string]any{}
				for arg, value := range p.Args {
					if name, ok := parameterNames[arg]; ok {
						values[name] = value
					}
				}
				value, err := resolver.resolve(p.Context, id, values)
				if err != nil {
					return nil, wrapRESTGraphQLError(err)
				}
				return value, nil
			},
		}
	}
	if len(fields) == 0 {
		fields["unavailable"] = &graph.Field{Type: graph.String, Resolve: func(graph.ResolveParams) (any, error) {
			return nil, errors.New("no eligible read operations are configured")
		}}
	}
	query := graph.NewObject(graph.ObjectConfig{Name: "Query", Fields: fields})
	return graph.NewSchema(graph.SchemaConfig{Query: query})
}

func graphTypeForOpenAPISchema(schema OutputSchema, name string, cache map[string]graph.Output) (graph.Output, error) {
	switch strings.ToLower(schema.Type) {
	case "array":
		if schema.Items == nil {
			return nil, errors.New("array schema has no items")
		}
		item, err := graphTypeForOpenAPISchema(*schema.Items, name+"Item", cache)
		if err != nil {
			return nil, err
		}
		return graph.NewList(item), nil
	case "object":
		if schema.AdditionalProperties != nil {
			valueType, err := graphTypeForOpenAPISchema(*schema.AdditionalProperties, name+"Value", cache)
			if err != nil {
				return nil, err
			}
			entry := graph.NewObject(graph.ObjectConfig{Name: graphName(name + "Entry"), Fields: graph.Fields{
				"key":   &graph.Field{Type: graph.NewNonNull(graph.String)},
				"value": &graph.Field{Type: valueType},
			}})
			return graph.NewList(entry), nil
		}
		if len(schema.Properties) == 0 {
			return nil, fmt.Errorf("object schema %s has no selectable properties", name)
		}
		if existing := cache[name]; existing != nil {
			return existing, nil
		}
		fields := graph.Fields{}
		object := graph.NewObject(graph.ObjectConfig{Name: name, Fields: fields})
		cache[name] = object
		required := make(map[string]bool, len(schema.Required))
		for _, property := range schema.Required {
			required[property] = true
		}
		propertyNames := make([]string, 0, len(schema.Properties))
		for property := range schema.Properties {
			propertyNames = append(propertyNames, property)
		}
		sort.Strings(propertyNames)
		usedNames := make(map[string]bool, len(propertyNames))
		for _, property := range propertyNames {
			fieldName := graphName(camelGraphQLName(property))
			if usedNames[fieldName] {
				return nil, fmt.Errorf("duplicate output field %q", fieldName)
			}
			usedNames[fieldName] = true
			fieldType, err := graphTypeForOpenAPISchema(schema.Properties[property], name+upperFirst(fieldName), cache)
			if err != nil {
				return nil, err
			}
			if required[property] {
				fieldType = graph.NewNonNull(fieldType)
			}
			fields[fieldName] = &graph.Field{Type: fieldType}
		}
		return object, nil
	case "integer":
		switch strings.ToLower(schema.Format) {
		case "int64":
			return int64Scalar, nil
		case "uint64":
			return uint64Scalar, nil
		}
		return graph.Int, nil
	case "number":
		return graph.Float, nil
	case "boolean":
		return graph.Boolean, nil
	case "string":
		return graph.String, nil
	case "":
		return nil, errors.New("OpenAPI output schema is missing its type")
	default:
		return nil, fmt.Errorf("unsupported OpenAPI output type %q", schema.Type)
	}
}

// PublicOutputType returns an allowlisted GraphQL output type for anonymous
// reads. The output types intentionally include public fields only; owner and
// operator operations are excluded before schema construction.
func PublicOutputType(operationID string) reflect.Type {
	switch operationID {
	case "getProfile", "getPublicProfile":
		return reflect.TypeOf(model.PublicProfile{})
	case "listPublicProfileLinks":
		return reflect.TypeOf([]model.PublicLink{})
	case "getPublicUserProfile":
		return reflect.TypeOf(publicUserProfileOutput{})
	case "autodiscover", "apiRoot":
		return reflect.TypeOf(autodiscoverOutput{})
	case "healthCheck":
		return reflect.TypeOf(publicHealthOutput{})
	case "getServerAuthLdap", "getServerAuthSaml":
		return reflect.TypeOf(publicAuthProviders{})
	case "getMCPHelp":
		return reflect.TypeOf(publicMCPHelpData{})
	case "getServerPreferences":
		return reflect.TypeOf(publicGuestPreferences{})
	case "getServerPreferencesSync":
		return reflect.TypeOf(publicGuestPreferenceDocument{})
	case "getServerContact":
		return reflect.TypeOf(publicContactData{})
	case "getServerAbout":
		return reflect.TypeOf(publicAboutData{})
	case "getServerHelp":
		return reflect.TypeOf(publicHelpData{})
	case "getServerPrivacy":
		return reflect.TypeOf(publicPrivacyData{})
	case "getServerTerms":
		return reflect.TypeOf(publicServerDocument{})
	case "getServerSecurity":
		return reflect.TypeOf(publicSecurityData{})
	case "getServerSecurityPolicy":
		return reflect.TypeOf(struct {
			Policy string `json:"policy"`
		}{})
	case "getServerSecurityThanks":
		return reflect.TypeOf(publicSecurityThanksData{})
	case "getServerSwagger":
		return reflect.TypeOf(publicSwaggerDocument{})
	case "listServices", "searchServices", "listPopularServices":
		return reflect.TypeOf([]publicServiceOutput{})
	case "getService":
		return reflect.TypeOf(publicServiceOutput{})
	case "listServiceCategories":
		return reflect.TypeOf([]publicServiceCategory{})
	case "getShortlink":
		return reflect.TypeOf(publicShortlinkOutput{})
	default:
		return nil
	}
}

type publicServiceOutput struct {
	Name              string `json:"name"`
	Category          string `json:"category"`
	IconURL           string `json:"icon_url,omitempty"`
	IconSVG           string `json:"icon_svg,omitempty"`
	URLPattern        string `json:"url_pattern,omitempty"`
	BackgroundColor   string `json:"background_color,omitempty"`
	TextColor         string `json:"text_color,omitempty"`
	Popularity        int    `json:"popularity"`
	IsActive          bool   `json:"is_active"`
	RequiresUsername  bool   `json:"requires_username"`
	PlaceholderText   string `json:"placeholder_text,omitempty"`
	ValidationPattern string `json:"validation_pattern,omitempty"`
}

func graphTypeForGoType(value reflect.Type, name string, cache map[reflect.Type]graph.Output) graph.Output {
	for value.Kind() == reflect.Pointer {
		value = value.Elem()
	}
	if value == reflect.TypeOf(time.Time{}) {
		return graph.String
	}
	switch value.Kind() {
	case reflect.Slice, reflect.Array:
		return graph.NewList(graphTypeForGoType(value.Elem(), name+"Item", cache))
	case reflect.String:
		return graph.String
	case reflect.Bool:
		return graph.Boolean
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32:
		return graph.Int
	case reflect.Int64, reflect.Uint64, reflect.Float32, reflect.Float64:
		return graph.Float
	case reflect.Struct:
		if existing, ok := cache[value]; ok {
			return existing
		}
		fields := graph.Fields{}
		object := graph.NewObject(graph.ObjectConfig{Name: name, Fields: fields})
		cache[value] = object
		for index := 0; index < value.NumField(); index++ {
			field := value.Field(index)
			if !field.IsExported() {
				continue
			}
			jsonName := strings.Split(field.Tag.Get("json"), ",")[0]
			if jsonName == "-" {
				continue
			}
			if jsonName == "" {
				jsonName = field.Name
			}
			fieldName := graphName(camelGraphQLName(jsonName))
			fields[fieldName] = &graph.Field{Type: graphTypeForGoType(field.Type, name+upperFirst(fieldName), cache)}
		}
		return object
	case reflect.Map:
		if value.Key().Kind() != reflect.String {
			return graph.String
		}
		entryValue := graphTypeForGoType(value.Elem(), name+"Value", cache)
		entry := graph.NewObject(graph.ObjectConfig{Name: graphName(name + "Entry"), Fields: graph.Fields{
			"key":   &graph.Field{Type: graph.NewNonNull(graph.String)},
			"value": &graph.Field{Type: entryValue},
		}})
		return graph.NewList(entry)
	default:
		return graph.String
	}
}

func camelGraphQLName(value string) string {
	var output strings.Builder
	upperNext := false
	for _, r := range value {
		if r == '_' || r == '-' {
			upperNext = true
			continue
		}
		if upperNext {
			output.WriteRune(unicode.ToUpper(r))
			upperNext = false
		} else {
			output.WriteRune(r)
		}
	}
	return output.String()
}

func upperFirst(value string) string {
	if value == "" {
		return value
	}
	return strings.ToUpper(value[:1]) + value[1:]
}
