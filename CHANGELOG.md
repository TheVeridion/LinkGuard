# Changelog

## Unreleased · v1.0.0 candidate

- Prepared the RC4 documentation for future public release under TheVeridion. Offline deployment remains the validated scope. Public release still requires approval.

- Network destination policy binds the connection to a validated public address and preserves hostname verification. Passive review, active inspection, provider lookup and submissions have separate consent and coverage.
- Local-first access with an opt-in shared scope, bounded requests, quotas, safe errors and security headers.
- Reconstructed container recipe, hash-locked Python dependencies, loopback-only ingress with private Unix transport, offline analysis backend and bounded Docker logging.
- English and Brazilian Portuguese deployment, privacy and threat-model material.

## Português · candidata v1.0.0

- Documentação da RC4 preparada para futura publicação sob a identidade TheVeridion. A implantação offline permanece como escopo validado. A publicação pública segue pendente de aprovação.

- Política de destino vinculada ao IP validado e verificação TLS preservada. Operações de rede têm autorizações e cobertura separadas.
- Acesso local por padrão, opção compartilhada, quotas, erros sanitizados e cabeçalhos de proteção.
- Receita de container reconstruída, dependências com hashes, borda restrita ao loopback, socket Unix privativo, backend sem rede e logs Docker limitados.
- Documentação em inglês e português brasileiro.

## Pre-release review · v1.0.0 RC4

- Rebuilt with CPython 3.13.18 on Debian 13 and refreshed hash-locked Python packages.
- Applied IDNA2008/UTS #46 host normalization, evaluation of every observed redirect and bounded decoding for heuristics only.
- Validated VirusTotal URL identity, labeled provider evidence by age, and separated declared HTTPS from inspected TLS.
- Added upstream cancellation, forwarding health checks and stronger Unix socket lifecycle controls.
- Added explicit offline availability, a clearing control and a URL-free report copy.
- Made offline the default when configuration is absent and required recent dated evidence for favorable reputation results.

### Português

- Base CPython 3.13.18 no Debian 13 e locks Python atualizados.
- Host normalizado por IDNA2008/UTS #46, avaliação dos saltos observados e decodificação limitada às heurísticas.
- Identidade VirusTotal e idade dos resultados verificadas. HTTPS declarado distinto de TLS observado.
- Cancelamento na borda, healthcheck de encaminhamento e proteção do ciclo de vida do socket.
- Disponibilidade offline explícita, limpeza e cópia sem URLs.
- Modo offline por padrão na ausência de configuração e evidência recente e datada para resultados de reputação favoráveis.
