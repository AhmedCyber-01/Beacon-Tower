# Kubernetes and Helm

## What I added
A Helm chart in `helm/nightwatch/` with the API, worker, beat, dashboard, PostgreSQL, Redis, and optionally Ollama and a celery-exporter. I wrote the manifests myself instead of pulling Bitnami subcharts, because I wanted to see and control every securityContext and every NetworkPolicy.

## Run it on kind
```bash
kind create cluster --name nightwatch
docker build -t nightwatch-collector:1.0 .
docker build -f docker/dashboard/Dockerfile -t nightwatch-dashboard:1.0 .
kind load docker-image nightwatch-collector:1.0 nightwatch-dashboard:1.0 --name nightwatch

helm install nightwatch helm/nightwatch -n nightwatch --create-namespace
kubectl -n nightwatch get pods -w

kubectl -n nightwatch port-forward svc/nightwatch-nightwatch-api 8001:8000
kubectl -n nightwatch port-forward svc/nightwatch-nightwatch-dashboard 8090:80
curl http://127.0.0.1:8001/health
```
For k3d it is the same with `k3d cluster create nightwatch` and `k3d image import ... -c nightwatch`.

Local checks that don't need a cluster:
```bash
helm lint helm/nightwatch
helm template t helm/nightwatch --set ollama.enabled=true --set monitoring.enabled=true | kubeconform -strict -kubernetes-version 1.30.0 -summary
```

## Local LLM and monitoring on Kubernetes
```bash
helm upgrade nightwatch helm/nightwatch -n nightwatch --set ollama.enabled=true     # pulls llama3.2:1b through a one-off Job
helm upgrade nightwatch helm/nightwatch -n nightwatch --set monitoring.enabled=true # adds celery-exporter
```
The model server has no outbound network at all. The pull Job starts its own temporary server, writes the model into the shared volume and exits.

## Secrets
Nothing secret is in `values.yaml`. On first install the chart generates random passwords and API keys into a Secret and keeps them on upgrades (it looks the Secret up). To use my own, I create a Secret with `POSTGRES_PASSWORD`, `REDIS_PASSWORD`, `NW_ADMIN_API_KEY`, `NW_READ_API_KEY`, `NW_DATABASE_URL`, `NW_REDIS_URL` and set `secrets.existingSecret`. Source and alert credentials (`NW_CRED_*`) go in separate Secrets I create by hand, and only the worker mounts them (the API gets its own LLM-key Secret), same split as in Compose.

```bash
kubectl -n nightwatch create secret generic nightwatch-worker-creds --from-literal=NW_CRED_OTX_API_KEY=...
helm upgrade nightwatch helm/nightwatch -n nightwatch --set secrets.workerCredentialsSecret=nightwatch-worker-creds
```

## Hardening
Every container: non-root, no privilege escalation, all capabilities dropped, read-only root filesystem (with small `emptyDir` mounts for `/tmp`), seccomp `RuntimeDefault`, requests and limits, and no service-account token mounted. The API has startup, readiness (`/ready`) and liveness (`/health`) probes.

NetworkPolicies start from deny-all and then open only what is needed: dashboard → api, api/worker/beat → postgres and redis, worker → the internet on 443 (private ranges excluded), api → ollama. The model server has no egress at all; only the one-off pull Job can reach the internet.

## Things I'm not sure about / trade-offs
- kind's default network plugin does **not** enforce NetworkPolicies. They're applied but only Calico, Cilium or k3s actually enforce them.
- Migrations run in an init container of the API, so I keep `api.replicas: 1`. With more replicas I'd move them to a Job.
- I rendered and schema-checked the chart (`helm lint`, `helm template`, kubeconform). I could not run it in a real cluster in my sandbox, so the first `helm install` on kind is the real test; read-only root filesystems on Postgres/Redis/Ollama are what I'd check first if a pod crash-loops.
- Postgres and Redis are single-replica StatefulSets. For anything real I'd use a managed database or an operator.

## Screenshot
`kubectl -n nightwatch get pods` → `docs/screenshots/pods-running.png`
