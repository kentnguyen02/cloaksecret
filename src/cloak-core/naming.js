'use strict';

// One naming grammar for app rows: discovery and owner-added rows must produce the same
// slug/title for the same folder, or the same app appears twice under two ids.
function slugOf(basename) {
  return String(basename).toLowerCase().replace(/^[.]+/, '').replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '');
}

function titleOf(basename) {
  const slug = slugOf(basename);
  return slug.split('-').map(w => w.charAt(0).toUpperCase() + w.slice(1)).join(' ') || String(basename);
}

module.exports = { slugOf, titleOf };
