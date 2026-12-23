/* Cassocial's Swagger UI startup code. The tool bundle and preset are vendored. */
(function () {
  'use strict';

  var page = document.getElementById('swagger-docs');
  if (!page || !window.SwaggerUIBundle || !window.SwaggerUIStandalonePreset) return;

  window.SwaggerUIBundle({
    url: page.dataset.spec,
    dom_id: '#swagger-ui',
    deepLinking: true,
    presets: [
      window.SwaggerUIBundle.presets.apis,
      window.SwaggerUIStandalonePreset
    ],
    layout: 'BaseLayout'
  });
})();
