package handler

import (
	"bytes"
	"html/template"
	"strings"

	"github.com/yuin/goldmark"
)

var markdownRenderer = goldmark.New()

func markdownTemplate(source string) template.HTML {
	var rendered bytes.Buffer
	if err := markdownRenderer.Convert([]byte(source), &rendered); err != nil {
		return template.HTML(template.HTMLEscapeString(source))
	}
	return template.HTML(rendered.String())
}

func markdownSectionTemplate(source string) template.HTML {
	rendered := string(markdownTemplate(source))
	return template.HTML(strings.NewReplacer(
		"<h5>", "<h6>", "</h5>", "</h6>",
		"<h4>", "<h6>", "</h4>", "</h6>",
		"<h3>", "<h5>", "</h3>", "</h5>",
		"<h2>", "<h4>", "</h2>", "</h4>",
		"<h1>", "<h3>", "</h1>", "</h3>",
	).Replace(rendered))
}
