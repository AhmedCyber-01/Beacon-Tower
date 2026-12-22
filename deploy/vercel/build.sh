#!/usr/bin/env bash
# Puts the dashboard and the saved DEMO DATA in public/, which is all Vercel serves.
set -euo pipefail
cd "$(dirname "$0")/../.."
mkdir -p public/static
cp -R backend/dashboard/. public/static/
cp deploy/vercel/demo-data.json public/static/demo-data.json
sed -e 's|<html lang="en">|<html lang="en" data-demo>|' \
    -e 's|<main id="view"|<p class="banner"><b class="demo">DEMO DATA</b> Everything on this public demo is made up.</p>\n  &|' \
    backend/dashboard/index.html > public/index.html
grep -q 'data-demo' public/index.html
grep -q 'class="banner"' public/index.html
