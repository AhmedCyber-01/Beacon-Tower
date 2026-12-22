# Kubernetes and Helm

## What I added
A Helm chart in `helm/beacon-tower/` with the API, worker, beat, dashboard, PostgreSQL, Redis, and optionally Ollama and a celery-exporter. I wrote the manifests myself instead of pulling Bitnami subcharts, because I wanted to see and control every securityContext and every NetworkPolicy.

## Run it on kind
```bash
kind create cluster --name beacon-tower
docker build -t beacon-tower-collector:1.0 .
docker build -f docker/dashboard/Dockerfile -t beacon-tower-dashboard:1.0 .
kind load docker-image beacon-tower-collector:1.0 beacon-tower-dashboard:1.0 --name beacon-tower

helm install beacon-tower helm/beacon-tower -n beacon-tower --create-namespace
kubectl -n beacon-tower get pods -w

kubectl -n beacon-tower port-forward svc/beacon-tower-api 8001:8000
kubectl -n beacon-tower port-forward svc/beacon-tower-dashboard 8090:80
curl http://127.0.0.1:8001/health
```
For k3d it is the same with `k3d cluster create beacon-tower` and `k3d image import ... -c beacon-tower`.

Local checks that don't need a cluster:
```bash
helm lint helm/beacon-tower
helm template t helm/beacon-tower --set ollama.enabled=true --set monitoring.enabled=true | kubeconform -strict -kubernetes-version 1.30.0 -summary
```

## Local LLM and monitoring on Kubernetes
```bash
helm upgrade beacon-tower helm/beacon-tower -n beacon-tower --set ollama.enabled=true     # pulls llama3.2:1b through a one-off Job
helm upgrade beacon-tower helm/beacon-tower -n beacon-tower --set monitoring.enabled=true # adds celery-exporter
```
The model server has no outbound network at all. The pull Job starts its own temporary server, writes the model into the shared volume and exits.

## Secrets
Nothing secret is in `values.yaml`. On first install the chart generates random passwords and API keys into a Secret and keeps them on upgrades (it looks the Secret up). To use my own, I create a Secret with `POSTGRES_PASSWORD`, `REDIS_PASSWORD`, `NW_ADMIN_API_KEY`, `NW_READ_API_KEY`, `NW_DATABASE_URL`, `NW_REDIS_URL` and set `secrets.existingSecret`. Source and alert credentials (`NW_CRED_*`) go in separate Secrets I create by hand, and only the worker mounts them (the API gets its own LLM-key Secret), same split as in Compose.

```bash
kubectl -n beacon-tower create secret generic beacon-tower-worker-creds --from-literal=NW_CRED_OTX_API_KEY=...
helm upgrade beacon-tower helm/beacon-tower -n beacon-tower --set secrets.workerCredentialsSecret=beacon-tower-worker-creds
```

## Hardening
Every container: non-root, no privilege escalation, all capabilities dropped, read-only root filesystem (with small `emptyDir` mounts for `/tmp`), seccomp `RuntimeDefault`, requests and limits, and no service-account token mounted. The API has startup, readiness (`/ready`) and liveness (`/health`) probes.

NetworkPolicies start from deny-all and then open only what is needed: dashboard → api, api/worker/beat → postgres and redis, worker → the internet on 443 (private ranges excluded), api → ollama. The model server has no egress at all; only the one-off pull Job can reach the internet.

## Things I'm not sure about / trade-offs
- NetworkPolicies only work if the cluster's network plugin enforces them. Older kind versions ignore them; Calico, Cilium and k3s enforce them.
- Migrations run in an init container of the API, so I keep `api.replicas: 1`. With more replicas I'd move them to a Job.
- GitHub Actions installs this chart on a real kind cluster on every push to `main` and checks that the API and dashboard answer. The Ollama option is only rendered and schema-checked, never started.
- Postgres and Redis are single-replica StatefulSets. For anything real I'd use a managed database or an operator.

## Screenshot
`kubectl -n beacon-tower get pods` → `docs/screenshots/pods-running.png`
