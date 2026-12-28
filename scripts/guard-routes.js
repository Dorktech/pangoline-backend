'use strict';
/**
 * Regenerate guard-routes.json from the guard route registry, for the
 * Pangoline library's Python unprotected-route detector:
 *
 *   node scripts/guard-routes.js
 *   PYTHONPATH=<library>/pangoline-agent python3 -m pangoline_agent \
 *     routes --routes-file guard-routes.json
 *
 * Exit 0 from the detector means every sensitive route is covered.
 */
const fs = require('node:fs');
const path = require('node:path');
const { detectorRouteList } = require('../src/pangoline-guard');

const out = path.join(__dirname, '..', 'guard-routes.json');
fs.writeFileSync(out, JSON.stringify(detectorRouteList(), null, 2) + '\n');
console.log(`wrote ${out} (${detectorRouteList().routes.length} routes)`);
