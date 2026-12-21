# CI/CD

## What the workflow does (`.github/workflows/ci.yml`)
On every push and pull request:
1. **test**: ruff, black, mypy, an Alembic upgrade + `alembic check`, and pytest with coverage that has to stay at or above 80%.
2. **build-and-scan**: builds the app image and the dashboard image, then scans both with Trivy and fails on CRITICAL findings (unfixed ones are ignored, since I can't do anything about them yet).
3. **helm**: `helm lint`, renders the chart with every option switched on, and checks the output against the Kubernetes schemas with kubeconform.

On a push to `main`, once those are green:
4. **publish**: builds both images and pushes them to `ghcr.io/<owner>/nightwatch-collector` and `nightwatch-dashboard`, tagged with the commit SHA. It uses the built-in `GITHUB_TOKEN`, so there is no secret to store.
5. **deploy-kind** (optional smoke test): creates a throwaway kind cluster in the runner, loads the images, runs `helm upgrade --install --wait` and curls `/health` through a port-forward.

## Why it is shaped like this
- Publishing only after the tests, scan and chart check pass means nothing broken ends up in the registry.
- I tag with the SHA rather than `latest`, so a deployment always points at one exact commit: `helm upgrade ... --set image.repository=ghcr.io/<owner>/nightwatch-collector --set image.tag=<sha>`.
- The kind job is the only place that proves the chart really starts. I could not run it in my sandbox (no Docker there), so the first run on GitHub is the real test. If it fails, the last step prints the pod descriptions.

## Things to know
- The first publish creates the packages as private. I need to link them to the repo in the package settings if I want to pull them from a cluster.
- `trivy-action@0.28.0` and `kind-action@v1` are pinned by tag, not by commit hash. Pinning by hash would be tighter.

## Screenshot
A green run on `main` → `docs/screenshots/github-actions-pass.png`
