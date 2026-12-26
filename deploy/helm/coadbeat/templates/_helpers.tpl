{{- define "coadbeat.name" -}}coadbeat{{- end -}}
{{- define "coadbeat.fullname" -}}{{ .Release.Name }}-coadbeat{{- end -}}
{{- define "coadbeat.labels" -}}
app.kubernetes.io/name: coadbeat
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}
{{- define "coadbeat.secretName" -}}
{{- if .Values.existingSecret }}{{ .Values.existingSecret }}{{- else }}{{ include "coadbeat.fullname" . }}-secret{{- end -}}
{{- end -}}
