#!/usr/bin/env bash
# Builds my public site in public/: the dashboard plus real data from public feeds.
# If the feeds don't answer, this fails on purpose, and Vercel keeps the last working site up.
set -euo pipefail
cd "$(dirname "$0")/../.."
mkdir -p public/static
cp -R backend/dashboard/. public/static/
sed -e 's|<html lang="en">|<html lang="en" data-public>|' \
    -e 's|<main id="view"|<p class="banner">Real reports from CISA and SANS. <span id="fresh"></span></p>\n  &|' \
    -e '/data-view="actors"/d' -e '/data-view="graph"/d' \
    -e 's|href="#/indicators">Indicators|href="#/indicators">CVEs|' -e 's|Find an indicator|Find a CVE|g' \
    -e 's|</body>|  <script defer src="/_vercel/insights/script.js"></script>\n&|' \
    backend/dashboard/index.html > public/index.html
grep -q 'data-public' public/index.html
grep -q 'class="banner"' public/index.html
grep -q '_vercel/insights' public/index.html
grep -q '>CVEs<' public/index.html
"${PYTHON:-python3}" -m backend.public_site public/static/site-data.json ${CA_BUNDLE:-}
