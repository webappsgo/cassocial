package server

import (
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/tdewolff/parse/v2"
	"github.com/tdewolff/parse/v2/css"
)

func TestEmbeddedProjectStylesheetsParse(t *testing.T) {
	err := fs.WalkDir(StaticFS, "static", func(name string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() || filepath.Ext(name) != ".css" || strings.Contains(name, "/vendor/") {
			return nil
		}
		content, err := StaticFS.ReadFile(name)
		if err != nil {
			return err
		}
		parser := css.NewParser(parse.NewInputBytes(content), false)
		for {
			grammar, _, _ := parser.Next()
			if grammar != css.ErrorGrammar {
				continue
			}
			if err := parser.Err(); err != nil && err != io.EOF {
				t.Errorf("%s: invalid CSS at offset %d: %v", name, parser.Offset(), err)
			}
			break
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk embedded static assets: %v", err)
	}
}

func TestEmbeddedProjectStylesheetsFollowCSSArchitecture(t *testing.T) {
	allowed, err := documentedCSSClasses()
	if err != nil {
		t.Fatal(err)
	}
	seen := make(map[string]bool)
	err = fs.WalkDir(StaticFS, "static/css", func(name string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() || filepath.Ext(name) != ".css" || strings.Contains(name, "/vendor/") || strings.Contains(name, "-theme.css") {
			return nil
		}
		seen[filepath.Base(name)] = true
		content, err := StaticFS.ReadFile(name)
		if err != nil {
			return err
		}
		lintEmbeddedStylesheet(t, name, content, allowed)
		return nil
	})
	if err != nil {
		t.Fatalf("walk embedded stylesheets: %v", err)
	}
	for _, expected := range []string{"common.css", "components.css", "public.css", "admin.css"} {
		if !seen[expected] {
			t.Errorf("required project stylesheet %s is missing", expected)
		}
	}
	for name := range seen {
		switch name {
		case "common.css", "components.css", "public.css", "admin.css":
		default:
			t.Errorf("hand-written stylesheet %s is outside the CSS architecture", name)
		}
	}
}

func TestCopyValuesRemainSelectableWithoutJavaScript(t *testing.T) {
	content, err := StaticFS.ReadFile("static/css/components.css")
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`(?s)\.copy-value\s*\{[^}]*user-select:\s*all`).Match(content) {
		t.Fatal("copy-value does not select its full visible text for manual copying")
	}
}

var cssClassPattern = regexp.MustCompile(`\.([A-Za-z_][A-Za-z0-9_-]*)`)

func documentedCSSClasses() (map[string]bool, error) {
	allowed := make(map[string]bool)
	ai, err := os.ReadFile("../../AI.md")
	if err != nil {
		return nil, err
	}
	idea, err := os.ReadFile("../../IDEA.md")
	if err != nil {
		return nil, err
	}
	cssDocs := sectionBetween(string(ai), "### Layout primitives", "## CSS Variable Reference")
	cssDocs += sectionBetween(string(idea), "### UI components", "### API routes")
	for _, match := range cssClassPattern.FindAllStringSubmatch(cssDocs, -1) {
		allowed[match[1]] = true
	}
	for _, n := range []string{"0", "1", "2", "3", "4", "6", "8"} {
		allowed["mt-"+n] = true
		allowed["mb-"+n] = true
	}
	for _, n := range []string{"1", "2", "3", "4", "6"} {
		allowed["gap-"+n] = true
	}
	for _, name := range []string{"site-main", "btn-primary", "btn-secondary", "btn-danger", "btn-ghost", "btn-icon", "badge-ok", "badge-warning", "badge-error", "badge-info", "badge-neutral", "badge-production", "badge-development", "badge-debug", "alert-info", "alert-success", "alert-warning", "alert-error", "toast-success", "toast-info", "toast-warning", "toast-error", "site-banner-info", "site-banner-warning", "site-banner-error", "site-banner-success"} {
		allowed[name] = true
	}
	delete(allowed, "red")
	delete(allowed, "big-box")
	delete(allowed, "spacing-sm")
	return allowed, nil
}

func sectionBetween(content, start, end string) string {
	startAt := strings.Index(content, start)
	if startAt < 0 {
		return ""
	}
	content = content[startAt:]
	if endAt := strings.Index(content[len(start):], end); endAt >= 0 {
		content = content[:len(start)+endAt]
	}
	return content
}

func lintEmbeddedStylesheet(t *testing.T, name string, content []byte, allowed map[string]bool) {
	t.Helper()
	base := filepath.Base(name)
	if !strings.HasPrefix(strings.TrimSpace(string(content)), "@layer") {
		t.Errorf("%s: first rule must declare its cascade layer", name)
	}
	firstLine := strings.TrimSpace(strings.SplitN(string(content), "\n", 2)[0])
	expectedLayer := map[string]string{"components.css": "components", "public.css": "pages", "admin.css": "pages"}[base]
	if base == "common.css" {
		if firstLine != "@layer reset, tokens, base, components, pages, utilities;" {
			t.Errorf("%s: missing canonical cascade layer order", name)
		}
	} else if expectedLayer != "" && firstLine != "@layer "+expectedLayer+";" && firstLine != "@layer "+expectedLayer+" {" {
		t.Errorf("%s: first layer must be %q", name, expectedLayer)
	}
	parser := css.NewParser(parse.NewInputBytes(content), false)
	layer := ""
	var layerStack []string
	var atRuleStack []string
	selector := ""
	declarations := 0
	componentElements := map[string]map[string]bool{
		"info-list":   {"dt": true, "dd": true},
		"data-table":  {"th": true, "td": true},
		"code-block":  {"pre": true},
		"toggle":      {"input": true},
		"check":       {"input": true},
		"site-footer": {"a": true, "p": true},
	}
	for {
		grammar, token, data := parser.Next()
		values := parser.Values()
		switch grammar {
		case css.BeginAtRuleGrammar:
			layerStack = append(layerStack, layer)
			atRule := cssTokenText(values)
			if token == css.AtKeywordToken {
				atRule = strings.ToLower(string(data)) + " " + atRule
			}
			atRuleStack = append(atRuleStack, strings.TrimSpace(atRule))
			if strings.HasPrefix(strings.TrimSpace(atRule), "@layer") {
				parts := strings.Fields(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(atRule), "@layer")))
				if len(parts) > 0 {
					layer = strings.TrimSuffix(parts[0], ";")
				}
			}
		case css.EndAtRuleGrammar:
			if len(layerStack) > 0 {
				layer = layerStack[len(layerStack)-1]
				layerStack = layerStack[:len(layerStack)-1]
			}
			if len(atRuleStack) > 0 {
				atRuleStack = atRuleStack[:len(atRuleStack)-1]
			}
		case css.BeginRulesetGrammar:
			selector = cssTokenText(values)
			declarations = 0
			if layer == "" {
				t.Errorf("%s: unlayered selector %q", name, selector)
			}
			inKeyframes := false
			for _, atRule := range atRuleStack {
				if strings.HasPrefix(atRule, "@keyframes") {
					inKeyframes = true
					break
				}
			}
			if !inKeyframes {
				lintSelector(t, name, selector, layer, allowed, componentElements)
			}
		case css.DeclarationGrammar, css.CustomPropertyGrammar:
			declarations++
			property := strings.ToLower(string(data))
			value := cssTokenText(values)
			lintDeclaration(t, name, selector, layer, property, value, atRuleStack)
		case css.EndRulesetGrammar:
			if layer == "utilities" {
				if expected, ok := utilityDeclarationCount(selector); ok && declarations != expected {
					t.Errorf("%s: utility selector %q has %d declarations, want %d", name, selector, declarations, expected)
				}
			}
		case css.ErrorGrammar:
			if err := parser.Err(); err != nil && err != io.EOF {
				t.Errorf("%s: CSS parse error at offset %d: %v", name, parser.Offset(), err)
			}
			return
		}
	}
}

func utilityDeclarationCount(selector string) (int, bool) {
	expected := map[string]int{
		"visually-hidden": 10,
		"text-start":      1, "text-center": 1, "text-end": 1, "text-muted": 1,
		"text-mono": 2, "nowrap": 1, "break-anywhere": 1, "truncate": 3,
		"stack-6": 1,
	}
	for _, match := range cssClassPattern.FindAllStringSubmatch(selector, -1) {
		className := match[1]
		if count, ok := expected[className]; ok {
			return count, true
		}
		if strings.HasPrefix(className, "mt-") || strings.HasPrefix(className, "mb-") || strings.HasPrefix(className, "gap-") {
			return 1, true
		}
	}
	return 0, false
}

func cssTokenText(tokens []css.Token) string {
	var b strings.Builder
	for _, token := range tokens {
		b.Write(token.Data)
	}
	return b.String()
}

func lintSelector(t *testing.T, name, selector, layer string, allowed map[string]bool, componentElements map[string]map[string]bool) {
	t.Helper()
	if strings.Contains(selector, "#") {
		t.Errorf("%s: ID selector is forbidden: %q", name, selector)
	}
	for _, match := range cssClassPattern.FindAllStringSubmatch(selector, -1) {
		className := match[1]
		if !allowed[className] && !strings.HasPrefix(className, "page-") {
			t.Errorf("%s: undocumented CSS class .%s in %q", name, className, selector)
		}
	}
	if layer == "components" {
		for _, branch := range strings.Split(selector, ",") {
			if cssSpecificityExceeds(branch, 0, 4, 1) {
				t.Errorf("%s: selector exceeds (0,4,1) specificity: %q", name, strings.TrimSpace(branch))
			}
		}
	}
	for _, branch := range strings.Split(selector, ",") {
		parts := strings.Fields(strings.NewReplacer(">", " ", "+", " ", "~", " ").Replace(branch))
		if len(parts) < 2 {
			continue
		}
		subject := bareSubjectElement(parts[len(parts)-1])
		if subject != "" {
			parent := parts[len(parts)-2]
			owner := ""
			for _, match := range cssClassPattern.FindAllStringSubmatch(parent, -1) {
				className := strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(match[1], "-sm"), "-lg"), "-xl")
				if _, ok := componentElements[className]; ok {
					owner = className
				}
			}
			if owner == "" || !componentElements[owner][subject] {
				t.Errorf("%s: descendant selector styles bare subject %q outside its owning component: %q", name, subject, selector)
			}
		}
	}
}

var bareSubjectPattern = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9-]*)(?::[A-Za-z-]+|\[[^]]+\])*$`)

func bareSubjectElement(selector string) string {
	match := bareSubjectPattern.FindStringSubmatch(selector)
	if len(match) == 2 {
		return match[1]
	}
	return ""
}

func cssSpecificityExceeds(selector string, maxIDs, maxClasses, maxElements int) bool {
	ids, classes, elements := 0, 0, 0
	for i := 0; i < len(selector); i++ {
		if strings.HasPrefix(selector[i:], ":where(") {
			depth := 1
			i += len(":where(")
			for i < len(selector) && depth > 0 {
				switch selector[i] {
				case '(':
					depth++
				case ')':
					depth--
				}
				i++
			}
			i--
			continue
		}
		switch selector[i] {
		case '#':
			ids++
		case '.':
			classes++
		case '[':
			classes++
			for i < len(selector) && selector[i] != ']' {
				i++
			}
		case ':':
			if i+1 < len(selector) && selector[i+1] == ':' {
				elements++
				i++
			} else {
				classes++
			}
		default:
			if isSelectorElementStart(selector, i) {
				elements++
			}
		}
	}
	return ids > maxIDs || classes > maxClasses || elements > maxElements
}

func isSelectorElementStart(selector string, i int) bool {
	if selector[i] < 'a' || selector[i] > 'z' {
		return false
	}
	if i == 0 {
		return true
	}
	for j := i - 1; j >= 0; j-- {
		if selector[j] == ' ' || selector[j] == '>' || selector[j] == '+' || selector[j] == '~' {
			return true
		}
		if selector[j] != '\t' && selector[j] != '\n' {
			return false
		}
	}
	return true
}

var (
	cssFixedLength  = regexp.MustCompile(`(?:^|[^a-z0-9_-])(?:[0-9]+(?:\.[0-9]+)?)(?:px|rem|em|ch|vh|vw|dvh|dvw|ms|s)(?:$|[^a-z0-9_-])`)
	cssLiteralColor = regexp.MustCompile(`(?i)#(?:[0-9a-f]{3,8})\b|\b(?:rgb|rgba|hsl|hsla|hwb|oklch|oklab)\s*\(`)
	cssPhysicalProp = regexp.MustCompile(`^(?:left|right|top|bottom|inset|inset-(?:left|right|top|bottom)|margin-(?:left|right|top|bottom)|padding-(?:left|right|top|bottom)|border-(?:left|right|top|bottom)(?:-.+)?|border-top-left-radius|border-top-right-radius|border-bottom-left-radius|border-bottom-right-radius|float|clear)$`)
	cssLogicalSize  = regexp.MustCompile(`^(?:min-|max-)?(?:inline|block)-size$`)
)

func lintDeclaration(t *testing.T, name, selector, layer, property, value string, atRules []string) {
	t.Helper()
	if strings.Contains(value, "!important") && layer != "tokens" {
		allowed := false
		for _, atRule := range atRules {
			condition := strings.ToLower(strings.TrimSpace(atRule))
			if strings.Contains(condition, "print") || strings.Contains(condition, "prefers-reduced-motion") {
				allowed = true
			}
		}
		if !allowed {
			t.Errorf("%s: !important is forbidden outside print and reduced-motion rules (%s %s)", name, selector, property)
		}
	}
	if cssPhysicalProp.MatchString(property) {
		t.Errorf("%s: physical property %s is forbidden (%s)", name, property, selector)
	}
	if cssLogicalSize.MatchString(property) {
		t.Errorf("%s: logical sizing property %s is forbidden; use width/height forms (%s)", name, property, selector)
	}
	if layer == "tokens" {
		return
	}
	if cssLiteralColor.MatchString(value) && strings.HasPrefix(property, "--") == false {
		t.Errorf("%s: literal color outside tokens layer (%s: %s)", name, property, value)
	}
	if property == "color" || strings.Contains(property, "color") || property == "fill" || property == "stroke" {
		if isLiteralNamedColor(strings.TrimSpace(value)) {
			t.Errorf("%s: named literal color outside tokens layer (%s: %s)", name, property, value)
		}
	}
	if property == "font-size" || property == "margin" || strings.HasPrefix(property, "margin-") || property == "padding" || strings.HasPrefix(property, "padding-") || property == "gap" || property == "row-gap" || property == "column-gap" || property == "border-radius" || strings.HasSuffix(property, "-radius") {
		if cssFixedLength.MatchString(value) || hasNonzeroBareNumber(value) {
			t.Errorf("%s: literal size outside tokens layer (%s: %s)", name, property, value)
		}
	}
}

func isLiteralNamedColor(value string) bool {
	switch strings.ToLower(value) {
	case "black", "white", "red", "green", "blue", "gray", "grey", "yellow", "orange", "purple", "pink", "navy", "teal", "silver", "maroon", "lime", "aqua", "fuchsia", "olive":
		return true
	default:
		return false
	}
}

var bareNumberPattern = regexp.MustCompile(`(?:^|\s)(?:[1-9][0-9]*)(?:\s|$)`)

func hasNonzeroBareNumber(value string) bool {
	return bareNumberPattern.MatchString(value)
}
