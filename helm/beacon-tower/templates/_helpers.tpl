{{- define "beacon-tower.fullname" -}}{{ if contains "beacon-tower" .Release.Name }}{{ .Release.Name }}{{ else }}{{ .Release.Name }}-beacon-tower{{ end }}{{- end -}}
{{- define "beacon-tower.labels" -}}
app.kubernetes.io/name: beacon-tower
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ .Chart.Name }}-{{ .Chart.Version }}
{{- end -}}
{{- define "beacon-tower.selector" -}}
app.kubernetes.io/name: beacon-tower
app.kubernetes.io/instance: {{ .root.Release.Name }}
app.kubernetes.io/component: {{ .component }}
{{- end -}}
{{- define "beacon-tower.secretName" -}}
{{ .Values.secrets.existingSecret | default (printf "%s-secrets" (include "beacon-tower.fullname" .)) }}
{{- end -}}
{{- define "beacon-tower.image" -}}{{ .Values.image.repository }}:{{ .Values.image.tag }}{{- end -}}

{{/* Container hardening used for every container. */}}
{{- define "beacon-tower.containerSecurity" -}}
securityContext:
  allowPrivilegeEscalation: false
  readOnlyRootFilesystem: true
  capabilities: {drop: [ALL]}
{{- end -}}

{{/* Environment shared by api, worker and beat: connection strings and config. */}}
{{- define "beacon-tower.commonEnv" -}}
- name: NW_DATABASE_URL
  valueFrom: {secretKeyRef: {name: {{ include "beacon-tower.secretName" . }}, key: NW_DATABASE_URL}}
- name: NW_REDIS_URL
  valueFrom: {secretKeyRef: {name: {{ include "beacon-tower.secretName" . }}, key: NW_REDIS_URL}}
- name: NW_ADMIN_API_KEY
  valueFrom: {secretKeyRef: {name: {{ include "beacon-tower.secretName" . }}, key: NW_ADMIN_API_KEY}}
- name: NW_READ_API_KEY
  valueFrom: {secretKeyRef: {name: {{ include "beacon-tower.secretName" . }}, key: NW_READ_API_KEY}}
{{- if .Values.ollama.enabled }}
- name: NW_LLM_PROVIDER
  value: ollama
- name: NW_LLM_MODEL
  value: {{ .Values.ollama.model | quote }}
- name: NW_LLM_BASE_URL
  value: http://{{ include "beacon-tower.fullname" . }}-ollama:11434
{{- end }}
{{- end -}}

{{/* Wait until the API answers /ready (it runs the migrations). */}}
{{- define "beacon-tower.waitForApi" -}}
- name: wait-for-api
  image: {{ include "beacon-tower.image" . }}
  imagePullPolicy: {{ .Values.image.pullPolicy }}
  command: ["python", "-c", "import time,urllib.request\nfor _ in range(120):\n    try:\n        urllib.request.urlopen('http://{{ include "beacon-tower.fullname" . }}-api:{{ .Values.api.port }}/ready', timeout=3); break\n    except Exception:\n        time.sleep(3)\nelse:\n    raise SystemExit('api never became ready')"]
  resources:
    requests: {cpu: 10m, memory: 32Mi}
    limits: {cpu: 100m, memory: 64Mi}
  {{- include "beacon-tower.containerSecurity" . | nindent 2 }}
{{- end -}}

{{- define "beacon-tower.peer" -}}
- podSelector:
    matchLabels: {{- include "beacon-tower.selector" . | nindent 6 }}
{{- end -}}
