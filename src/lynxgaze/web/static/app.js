// Lynx Gaze dashboard. Loaded from this origin only (CSP); no inline code.
// Text from tools is never inserted as HTML: only textContent and Cytoscape labels.
(function () {
  "use strict";

  // Poll a running scan's status and reload the page when it has finished.
  var status = document.getElementById("scan-status");
  if (status && status.dataset.active) {
    var url = status.dataset.statusUrl;
    var timer = setInterval(function () {
      fetch(url, { credentials: "same-origin", headers: { Accept: "application/json" } })
        .then(function (r) { return r.ok ? r.json() : null; })
        .then(function (data) {
          if (data && !data.active) { clearInterval(timer); window.location.reload(); }
        })
        .catch(function () { /* transient: try again on the next tick */ });
    }, 2000);
  }

  // Ask before destructive actions.
  document.querySelectorAll("form[data-confirm]").forEach(function (form) {
    form.addEventListener("submit", function (event) {
      if (!window.confirm(form.dataset.confirm)) { event.preventDefault(); }
    });
  });

  // Entity graph.
  var box = document.getElementById("graph");
  if (box && window.cytoscape) {
    var details = document.getElementById("graph-details");
    var colours = { corroborated: "#1f7a43", analyst_confirmed: "#1f7a43", unverified: "#c28a00", contested: "#b3261e" };
    fetch(box.dataset.graphUrl, { credentials: "same-origin", headers: { Accept: "application/json" } })
      .then(function (r) { return r.json(); })
      .then(function (graph) {
        var big = graph.nodes.length > 40;
        var cy = window.cytoscape({
          container: box,
          elements: { nodes: graph.nodes, edges: graph.edges },
          minZoom: 0.1,
          maxZoom: 1.5,  // a few nodes would otherwise fill the box with giant labels
          style: [
            { selector: "node", style: {
              "label": "data(label)", "font-size": 9, "text-wrap": "ellipsis", "text-max-width": 110,
              // Labels appear once there is room to read them (zoom in on large graphs).
              "min-zoomed-font-size": 7,
              "background-color": function (n) { return colours[n.data("status")] || "#5d6677"; },
              "width": function (n) { return 12 + 18 * n.data("score"); },
              "height": function (n) { return 12 + 18 * n.data("score"); } } },
            { selector: "edge", style: {
              "width": 1, "line-color": "#c3c9d4", "target-arrow-shape": "triangle",
              "target-arrow-color": "#c3c9d4", "curve-style": big ? "straight" : "bezier",
              "label": big ? "" : "data(type)", "font-size": 7, "color": "#5d6677" } },
            { selector: ":selected", style: { "border-width": 3, "border-color": "#2456a6" } }
          ],
          // Results usually hang off the seed: rings around the best-connected node
          // stay readable at any size, where a force layout or a grid tangles.
          layout: big
            ? { name: "concentric", padding: 30, minNodeSpacing: 6, animate: false,
                concentric: function (n) { return n.degree(); },
                levelWidth: function () { return 1; } }
            : { name: "cose", animate: false, padding: 40, nodeRepulsion: function () { return 1000000; },
                idealEdgeLength: function () { return 120; }, componentSpacing: 160 }
        });
        cy.on("tap", "node", function (event) {
          var d = event.target.data();
          details.textContent = d.type + "  " + d.label + "\nstatus: " + (d.status || "-") +
            "  score: " + d.score + "\nsources: " + (d.sources || []).join(", ");
        });
        if (graph.truncated) {
          details.textContent = "Showing the highest-scoring nodes; " + graph.truncated +
            " more are in the downloadable reports.";
        }
      })
      .catch(function () { details.textContent = "The graph could not be loaded."; });
  }
}());
