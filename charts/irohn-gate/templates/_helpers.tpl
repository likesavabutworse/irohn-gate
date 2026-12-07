{{- define "irohn-gate.name" -}}{{ .Release.Name }}{{- end -}}
{{- define "irohn-gate.labels" -}}
app.kubernetes.io/name: irohn-gate
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end -}}
{{- define "irohn-gate.selector" -}}
app.kubernetes.io/name: irohn-gate
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}
{{- define "irohn-gate.validate" -}}
{{- if and (gt (int .Values.replicaCount) 1) (not .Values.leaderElection.enabled) -}}
{{- fail "replicaCount > 1 needs leaderElection.enabled: replicas share one EndpointId" -}}
{{- end -}}
{{- end -}}
