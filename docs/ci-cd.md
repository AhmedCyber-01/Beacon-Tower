# CI/CD

## What the workflow does (`.github/workflows/ci.yml`)
On every push and pull request:
1. **test**: ruff, black, mypy, an Alembic upgrade + `alembic check`, and pytest with coverage that has to stay at or above 80%.
2. **build-and-scan**: builds the app image and the dashboard image, then scans both with Trivy and fails on CRITICAL findings (unfixed ones are ignored, since I can't do anything about them yet).
3. **helm**: `helm lint`, renders the chart with every option switched on, and checks the output against the Kubernetes schemas with kubeconform.

On a push to `main`, once those are green:
4. **compose** (every push and pull request): starts the full Compose stack with monitoring and checks each service.
5. **publish** (after everything else, including the kind test): builds both images and pushes them to `ghcr.io/<owner>/beacon-tower-collector` and `beacon-tower-dashboard`, tagged with the commit SHA. It uses the built-in `GITHUB_TOKEN`, so there is no secret to store.
6. **deploy-kind** (optional smoke test): creates a throwaway kind cluster in the runner, loads the images, runs `helm upgrade --install --wait` and curls `/health` through a port-forward.

## Why it is shaped like this
- Publishing only after the tests, scan and chart check pass means nothing broken ends up in the registry.
- I tag with the SHA rather than `latest`, so a deployment always points at one exact commit: `helm upgrade ... --set image.repository=ghcr.io/<owner>/beacon-tower-collector --set image.tag=<sha>`.
- The kind job is the only place that proves the chart really starts. If it fails, the last step prints the pod descriptions.

## Things to know
- The first publish creates the packages as private. I need to link them to the repo in the package settings if I want to pull them from a cluster.
- I pinned the Trivy action to a commit hash. The other actions are pinned by tag, which is looser.

## Screenshot
A green run on `main` → `docs/screenshots/github-actions-pass.png`
