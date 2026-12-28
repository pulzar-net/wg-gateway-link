{{- define "gwl.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "gwl.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "gwl.selectorLabels" -}}
app.kubernetes.io/name: {{ include "gwl.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "gwl.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
{{ include "gwl.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "gwl.image" -}}
{{- printf "%s:%s" .Values.image.repository (.Values.image.tag | default .Chart.AppVersion) -}}
{{- end -}}

{{- define "gwl.sshSecret" -}}
{{- .Values.ssh.existingSecret | default (printf "%s-ssh" (include "gwl.fullname" .)) -}}
{{- end -}}

{{- define "gwl.wireguardSecret" -}}
{{- .Values.wireguard.existingSecret | default (printf "%s-wireguard" (include "gwl.fullname" .)) -}}
{{- end -}}

{{- define "gwl.sealSecret" -}}
{{- .Values.sessions.sealKeySecret | default (printf "%s-session-seal" (include "gwl.fullname" .)) -}}
{{- end -}}

{{- define "gwl.consoleCaSecret" -}}
{{- .Values.consoleCa.existingSecret | default (printf "%s-console-ca" (include "gwl.fullname" .)) -}}
{{- end -}}

{{- define "gwl.stateClaim" -}}
{{- .Values.wireguard.persistence.existingClaim | default (printf "%s-state" (include "gwl.fullname" .)) -}}
{{- end -}}

{{- /* Whether the chart keeps an SSH secret: values given, or one it made before. */ -}}
{{- define "gwl.hasSsh" -}}
{{- if or .Values.ssh.existingSecret .Values.ssh.privateKey .Values.ssh.knownHosts (lookup "v1" "Secret" .Release.Namespace (printf "%s-ssh" (include "gwl.fullname" .))) -}}true{{- end -}}
{{- end -}}

{{- define "gwl.hasConsoleCa" -}}
{{- if or .Values.consoleCa.existingSecret .Values.consoleCa.certificate -}}true{{- end -}}
{{- end -}}

{{- /* A value from a {name, key} Secret reference, as an env entry. */ -}}
{{- define "gwl.secretEnv" -}}
- name: {{ .env }}
  valueFrom:
    secretKeyRef:
      name: {{ .ref.name | quote }}
      key: {{ .ref.key | quote }}
{{- end -}}

{{/* The cleaner signs in to OpenBao with this release's service account. */}}
{{- define "gwl.k8sCleaner" -}}
{{- if and .Values.openbao.addr .Values.openbao.cleaner.kubernetesRole }}true{{ end }}
{{- end }}
