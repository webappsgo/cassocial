package config

import (
	"fmt"
	"log"
	"net/url"
	"reflect"
	"regexp"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
	"unicode/utf8"
)

var privacyPolicyVersionPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,32}$`)

// ValidatePrivacySettings validates operator-configurable privacy settings.
func ValidatePrivacySettings(p PrivacyConfig) error {
	tooLong := func(key, value string, max int) error {
		if utf8.RuneCountInString(value) > max {
			return fmt.Errorf("server.privacy.%s must be at most %d characters", key, max)
		}
		return nil
	}
	for key, value := range map[string]string{"consent.message": p.Consent.Message, "consent.message_if_sold": p.Consent.MessageIfSold, "retention.period": p.Retention.Period} {
		if err := tooLong(key, value, 2000); err != nil {
			return err
		}
	}
	if !p.Data.StoredOnServer {
		return fmt.Errorf("server.privacy.data.stored_on_server must be true")
	}
	for key, value := range map[string]string{"consent.buttons.accept": p.Consent.Buttons.Accept, "consent.buttons.decline": p.Consent.Buttons.Decline, "consent.preferences_text": p.Consent.PreferencesText} {
		if err := tooLong(key, value, 40); err != nil {
			return err
		}
	}
	if err := tooLong("consent.policy.text", p.Consent.Policy.Text, 80); err != nil {
		return err
	}
	if !privacyPolicyVersionPattern.MatchString(p.Consent.Policy.Version) {
		return fmt.Errorf("server.privacy.consent.policy.version is invalid")
	}
	policyURL := p.Consent.Policy.URL
	parsed, parseErr := url.Parse(policyURL)
	if parseErr != nil {
		return fmt.Errorf("server.privacy.consent.policy.url must be a relative path or HTTPS URL")
	}
	relativePolicyURL := strings.HasPrefix(policyURL, "/") && !strings.HasPrefix(policyURL, "//") && parsed.Host == ""
	securePolicyURL := parsed.Scheme == "https" && parsed.Host != "" && parsed.User == nil
	if !relativePolicyURL && !securePolicyURL {
		return fmt.Errorf("server.privacy.consent.policy.url must be a relative path or HTTPS URL")
	}

	if len(p.Data.Sharing) > 20 {
		return fmt.Errorf("server.privacy.data.sharing must have at most 20 entries")
	}
	for i, item := range p.Data.Sharing {
		for field, value := range map[string]string{"condition": item.Condition, "when": item.When, "data": item.Data} {
			if err := tooLong(fmt.Sprintf("data.sharing[%d].%s", i, field), value, 500); err != nil {
				return err
			}
		}
	}
	if len(p.ThirdParty.Services) > 50 {
		return fmt.Errorf("server.privacy.third_party.services must have at most 50 entries")
	}
	for i, service := range p.ThirdParty.Services {
		for field, value := range map[string]string{"name": service.Name, "purpose": service.Purpose, "data_sent": service.DataSent} {
			if strings.TrimSpace(value) == "" || utf8.RuneCountInString(value) > 200 {
				return fmt.Errorf("server.privacy.third_party.services[%d].%s is required and must be at most 200 characters", i, field)
			}
		}
		serviceURL, err := url.Parse(service.PolicyURL)
		if err != nil || serviceURL.Scheme != "https" || serviceURL.Host == "" || serviceURL.User != nil {
			return fmt.Errorf("server.privacy.third_party.services[%d].policy_url must be HTTPS", i)
		}
	}
	return nil
}

func fallbackInvalidPrivacySettings(candidate, lower *Config, source string) error {
	if candidate == nil || lower == nil {
		return nil
	}
	if err := ValidatePrivacySettings(lower.Server.Privacy); err != nil {
		return nil
	}
	for attempts := 0; attempts < 64; attempts++ {
		err := ValidatePrivacySettings(candidate.Server.Privacy)
		if err == nil {
			return nil
		}
		message := err.Error()
		path, found := strings.CutPrefix(message, "server.privacy.")
		if !found {
			return err
		}
		path, _, _ = strings.Cut(path, " ")
		if path == "" || !restorePrivacyPath(&candidate.Server.Privacy, &lower.Server.Privacy, path) {
			return fmt.Errorf("%s has invalid privacy configuration: %w", source, err)
		}
		log.Printf("WARN: invalid server.privacy.%s in %s; using the lower configuration value", path, source)
	}
	return fmt.Errorf("%s has too many invalid privacy settings", source)
}

func clonePrivacyConfig(privacy PrivacyConfig) PrivacyConfig {
	clone := privacy
	clone.Data.Sharing = append([]PrivacySharingConfig(nil), privacy.Data.Sharing...)
	clone.ThirdParty.Services = append([]PrivacyServiceConfig(nil), privacy.ThirdParty.Services...)
	return clone
}

func restorePrivacyPath(candidate, lower *PrivacyConfig, path string) bool {
	if candidate == nil || lower == nil {
		return false
	}
	return restoreConfigPath(reflect.ValueOf(candidate).Elem(), reflect.ValueOf(lower).Elem(), strings.Split(path, "."))
}

func restoreConfigPath(candidate, lower reflect.Value, parts []string) bool {
	if !candidate.IsValid() || !lower.IsValid() || len(parts) == 0 {
		return false
	}
	if candidate.Kind() == reflect.Pointer {
		if candidate.IsNil() || lower.IsNil() {
			return false
		}
		return restoreConfigPath(candidate.Elem(), lower.Elem(), parts)
	}
	if candidate.Kind() == reflect.Map {
		if candidate.Type().Key().Kind() != reflect.String {
			return false
		}
		key := reflect.ValueOf(parts[0]).Convert(candidate.Type().Key())
		currentValue, lowerValue := candidate.MapIndex(key), lower.MapIndex(key)
		if !currentValue.IsValid() {
			return false
		}
		if !lowerValue.IsValid() {
			candidate.SetMapIndex(key, reflect.Value{})
			return true
		}
		updated := reflect.New(candidate.Type().Elem()).Elem()
		updated.Set(currentValue)
		if len(parts) == 1 {
			updated.Set(lowerValue)
		} else if !restoreConfigPath(updated, lowerValue, parts[1:]) {
			return false
		}
		candidate.SetMapIndex(key, updated)
		return true
	}
	if candidate.Kind() != reflect.Struct || lower.Kind() != reflect.Struct {
		return false
	}
	for index := 0; index < candidate.NumField(); index++ {
		fieldType := candidate.Type().Field(index)
		tag := strings.Split(fieldType.Tag.Get("yaml"), ",")[0]
		if tag == "" {
			tag = fieldType.Name
		}
		currentField := candidate.Field(index)
		lowerField := lower.Field(index)
		if !currentField.CanSet() {
			return false
		}
		fieldName, indexText, hasIndex := strings.Cut(parts[0], "[")
		if !hasIndex {
			fieldName = parts[0]
		}
		if tag != fieldName {
			continue
		}
		if hasIndex {
			indexText = strings.TrimSuffix(indexText, "]")
			itemIndex, err := strconv.Atoi(indexText)
			if err != nil || currentField.Kind() != reflect.Slice || itemIndex < 0 || itemIndex >= currentField.Len() {
				return false
			}
			if itemIndex >= lowerField.Len() {
				currentField.Set(reflect.AppendSlice(currentField.Slice(0, itemIndex), currentField.Slice(itemIndex+1, currentField.Len())))
				return true
			}
			if len(parts) == 1 {
				currentField.Index(itemIndex).Set(lowerField.Index(itemIndex))
				return true
			}
			return restoreConfigPath(currentField.Index(itemIndex), lowerField.Index(itemIndex), parts[1:])
		}
		if len(parts) == 1 || currentField.Kind() == reflect.Slice {
			currentField.Set(lowerField)
			return true
		}
		return restoreConfigPath(currentField, lowerField, parts[1:])
	}
	return false
}

func sanitizePrivacyLayer(data []byte, lower PrivacyConfig, source string) ([]byte, error) {
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return nil, err
	}
	if len(document.Content) == 0 {
		return data, nil
	}
	root := document.Content[0]
	if root.Kind != yaml.MappingNode {
		return data, nil
	}
	server := mappingValue(root, "server")
	if server == nil {
		return data, nil
	}
	if server.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("%s server must be a mapping", source)
	}
	privacy := mappingValue(server, "privacy")
	if privacy == nil {
		return data, nil
	}
	if err := sanitizePrivacyNode(privacy, reflect.TypeOf(PrivacyConfig{}), reflect.ValueOf(lower), "server.privacy", source); err != nil {
		return nil, err
	}
	return yaml.Marshal(&document)
}

func sanitizePrivacyNode(node *yaml.Node, typ reflect.Type, lower reflect.Value, path, source string) error {
	if typ.Kind() == reflect.Struct {
		if node.Kind != yaml.MappingNode {
			return fmt.Errorf("%s in %s must be a mapping", path, source)
		}
		known := map[string]reflect.StructField{}
		for index := 0; index < typ.NumField(); index++ {
			field := typ.Field(index)
			name := strings.Split(field.Tag.Get("yaml"), ",")[0]
			if name != "" && name != "-" {
				known[name] = field
			}
		}
		for index := 0; index+1 < len(node.Content); {
			key, value := node.Content[index], node.Content[index+1]
			field, ok := known[key.Value]
			if !ok {
				log.Printf("WARN: unknown %s.%s in %s; ignoring key", path, key.Value, source)
				node.Content = append(node.Content[:index], node.Content[index+2:]...)
				continue
			}
			lowerField := lower.FieldByName(field.Name)
			fieldPath := path + "." + key.Value
			if err := sanitizePrivacyNode(value, field.Type, lowerField, fieldPath, source); err != nil {
				return err
			}
			index += 2
		}
		return nil
	}
	if typ.Kind() == reflect.Slice {
		if node.Kind != yaml.SequenceNode {
			return fmt.Errorf("%s in %s must be a sequence", path, source)
		}
		for index, item := range node.Content {
			lowerItem := reflect.New(typ.Elem()).Elem()
			if lower.IsValid() && lower.Kind() == reflect.Slice && index < lower.Len() {
				lowerItem = lower.Index(index)
			}
			if err := sanitizePrivacyNode(item, typ.Elem(), lowerItem, fmt.Sprintf("%s[%d]", path, index), source); err != nil {
				return err
			}
		}
		return nil
	}
	if node.Kind != yaml.ScalarNode || scalarTagForType(typ) != node.Tag {
		if !lower.IsValid() || !lower.CanInterface() {
			return fmt.Errorf("%s in %s has invalid scalar type and no lower-layer value", path, source)
		}
		encoded, err := yaml.Marshal(lower.Interface())
		if err != nil {
			return fmt.Errorf("marshal lower privacy value %s: %w", path, err)
		}
		var replacement yaml.Node
		if err := yaml.Unmarshal(encoded, &replacement); err != nil || len(replacement.Content) != 1 {
			return fmt.Errorf("encode lower privacy value %s", path)
		}
		*node = *replacement.Content[0]
		log.Printf("WARN: invalid %s in %s; using the lower configuration value", path, source)
	}
	return nil
}

func scalarTagForType(typ reflect.Type) string {
	switch typ.Kind() {
	case reflect.Bool:
		return "!!bool"
	case reflect.String:
		return "!!str"
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64,
		reflect.Float32, reflect.Float64:
		return "!!int"
	default:
		return ""
	}
}

func mappingValue(node *yaml.Node, name string) *yaml.Node {
	for index := 0; index+1 < len(node.Content); index += 2 {
		if node.Content[index].Value == name {
			return node.Content[index+1]
		}
	}
	return nil
}
