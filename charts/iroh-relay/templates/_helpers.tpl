{{- define "iroh-relay.selector" -}}
app.kubernetes.io/name: iroh-relay
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "iroh-relay.config" -}}
{{- $ids := list }}
{{- if .Values.gatewayId }}{{- $ids = append $ids .Values.gatewayId }}{{- end }}
{{- range .Values.clients }}
{{- if not (kindIs "string" .id) }}{{ fail "clients[].id must be a quoted string" }}{{ end }}
{{- $ids = append $ids .id }}
{{- end }}
{{- if not .Values.openToEveryone }}
{{- if not .Values.gatewayId }}{{ fail "set gatewayId, or openToEveryone: true" }}{{ end }}
{{- end }}
enable_metrics = false
{{- if .Values.tls.secretName }}
http_bind_addr = "[::]:8080"
enable_quic_addr_discovery = true
{{- else }}
http_bind_addr = "[::]:3340"
{{- end }}
{{- if .Values.openToEveryone }}
access = "everyone"
{{- else }}
access.allowlist = {{ $ids | uniq | toJson }}
{{- end }}
{{- if .Values.tls.secretName }}

[tls]
cert_mode = "Manual"
https_bind_addr = "[::]:8443"
quic_bind_addr = "[::]:7842"
manual_cert_path = "/etc/iroh-relay/tls/tls.crt"
manual_key_path = "/etc/iroh-relay/tls/tls.key"
{{- end }}
{{- end -}}
