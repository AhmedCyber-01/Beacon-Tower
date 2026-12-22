# Monitoring: Prometheus and Grafana

## What I added
Prometheus scrapes two things: the API's `/metrics` and a `celery-exporter` that watches Celery through Redis. Grafana loads a dashboard and an alert rule from files, so nothing is clicked together by hand. It all sits behind the Compose profile `monitoring`, so the normal stack stays small.

```bash
cp .env.example .env        # fill in the passwords, including GRAFANA_ADMIN_PASSWORD
docker compose --profile monitoring up -d --build
```

- Prometheus: http://127.0.0.1:9090 (Status → Targets should show `beacon-tower-api` and `celery` as UP)
- Grafana: http://127.0.0.1:3000, user `admin`, the password from `.env`. The dashboard is in the Beacon-Tower folder.

## What the metrics are
| Where | Metric | Why |
|---|---|---|
| API | `beacon_tower_http_requests_total`, `beacon_tower_http_request_seconds` | request rate, errors, latency |
| API (from the database at scrape time) | `beacon_tower_collection_runs_total`, `beacon_tower_collector_last_success_timestamp_seconds`, `beacon_tower_sources`, `beacon_tower_records` … | collector runs and freshness |
| celery-exporter | `celery_queue_length`, `celery_task_succeeded_total`, `celery_task_failed_total`, `celery_task_runtime`, `celery_worker_up` | queue depth, success/failure, duration, worker health |

I turned on `worker_send_task_events` in Celery, because the exporter needs events for the task counters.

## Dashboard panels
API request rate, p50/p95 latency, 5xx errors, queue depth, succeeded vs failed tasks, task duration, workers up / API up / database reachable, sources by health, collector runs per source and minutes since each source last succeeded.

## Alerts
- Prometheus rules (`monitoring/prometheus/alerts.yml`): worker down, task failure rate over 25%, API down, collector stale for 6 hours.
- Grafana alert rule (provisioned): "Celery worker down". I did not set up a contact point, so it only shows in the Grafana UI until I add one.

## Trade-offs / honest notes
- I pinned the images by version (Prometheus 2.55.1, Grafana 11.3.0, celery-exporter 0.12.2).
- Container health (CPU/memory per container) needs cAdvisor, which I left out. The "container health" panels are the API, worker, and database being up.
- I tested the worker alert by stopping the worker. It fired after 2 minutes in both Prometheus and Grafana, and cleared once the worker was back.
- celery-exporter's default timing buckets stop at 10 seconds, so my slower collection jobs all showed up as 10. I raised the limit to 10 minutes, which is my task time limit.
- Metrics from the database are recomputed on each scrape; that's fine for this size.
- GitHub Actions starts this stack on every push and checks that all Prometheus targets are up and that Grafana loaded the dashboard and the alert rule.

## Screenshot
![My Grafana dashboard](screenshots/grafana-dashboard.png)

I took this during a test run with the CISA sources that are hosted on GitHub. The API requests are test traffic I sent myself.
