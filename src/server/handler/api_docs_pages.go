package handler

import (
	"net/http"
)

type apiDocsPageData struct {
	BaseTemplateData
	Endpoint string
}

func (rt *Router) serveGraphQLDocsPage(w http.ResponseWriter, r *http.Request) {
	base := newBaseData(rt, r)
	base.MetaTitle = base.T("docs.graphql.title")
	base.MetaDescription = base.T("docs.graphql.description")
	base.ExtraStyles = []string{
		"/static/vendor/graphiql/graphiql.min.css?v=" + assetStamp(),
		"/static/css/graphql-theme.css",
	}
	base.ExtraScripts = []string{
		"/static/vendor/react/react.production.min.js?v=" + assetStamp(),
		"/static/vendor/react-dom/react-dom.production.min.js?v=" + assetStamp(),
		"/static/vendor/graphiql/graphiql.min.js?v=" + assetStamp(),
		"/static/js/docs-graphql.js?v=" + assetStamp(),
	}
	endpoint := rt.buildURL(r, base.APIBase+"/server/graphql")
	if endpoint == "" {
		endpoint = rt.requestBaseURL(r) + base.APIBase + "/server/graphql"
	}
	renderTemplate(w, "graphql_docs", apiDocsPageData{BaseTemplateData: base, Endpoint: endpoint})
}

func (rt *Router) serveSwaggerDocsPage(w http.ResponseWriter, r *http.Request) {
	base := newBaseData(rt, r)
	base.MetaTitle = base.T("docs.swagger.title")
	base.MetaDescription = base.T("docs.swagger.description")
	base.ExtraStyles = []string{
		"/static/vendor/swagger/swagger-ui.css?v=" + assetStamp(),
		"/static/css/swagger-theme.css",
	}
	base.ExtraScripts = []string{
		"/static/vendor/swagger/swagger-ui-bundle.js?v=" + assetStamp(),
		"/static/vendor/swagger/swagger-ui-standalone-preset.js?v=" + assetStamp(),
		"/static/js/docs-swagger.js?v=" + assetStamp(),
	}
	spec := rt.buildURL(r, base.APIBase+"/server/swagger")
	if spec == "" {
		spec = rt.requestBaseURL(r) + base.APIBase + "/server/swagger"
	}
	renderTemplate(w, "swagger_docs", apiDocsPageData{BaseTemplateData: base, Endpoint: spec})
}
