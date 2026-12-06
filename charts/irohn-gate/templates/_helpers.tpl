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
