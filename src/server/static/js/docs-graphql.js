/* Cassocial's GraphiQL startup code. The tool bundle and React are vendored. */
(function () {
  'use strict';

  var page = document.getElementById('graphiql');
  var mount = document.getElementById('graphiql-app');
  if (!page || !mount || !window.GraphiQL || !window.React || !window.ReactDOM) return;

  var fetcher = window.GraphiQL.createFetcher({ url: page.dataset.endpoint });
  window.ReactDOM.render(
    window.React.createElement(window.GraphiQL, { fetcher: fetcher }),
    mount
  );
})();
