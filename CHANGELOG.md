# Changelog

## RC5 review follow-up - 2026-12-22

- Clear the previous result and copy action before validating a new analysis. Explain malformed manual consent locally and clear the sensitive fields.
- Align the copy label in both privacy guides. Document RDAP environment handling, separate laboratory and gateway package requirements, and outstanding validation work.

## RC5 security refresh — 2026-12-22

- Refreshed the pinned Linux/amd64 base with Debian updates for glibc, OpenSSL and shadow. The base includes the required zstd update.
- Added package version checks and removed pip and ensurepip from the test image after dependency installation. See [validation](docs/validation.md) for residual risks.

## RC5 integrated candidate — 2026-12-22

- Integrated the latest R2 concurrency, timeout, redirect and UI changes with the reviewed RC5 gateway. Passed the offline suite and live gateway acceptance.
- Prepared a source-only public distribution, excluding private audit records. See [validation](docs/validation.md).

## RC5 private candidate · 2026-12-19

- Added an editable complete lookup preset for the observed destination. GET and query sharing still require explicit consent. The page explains missing authorization before sending a request or clearing the access token.

## RC5 privada · 19/12/2026

- A consulta completa seleciona a inspeção e as consultas disponíveis para o destino final. Cada opção pode ser alterada. A autorização de GET e de parâmetros fica junto de Analisar. A tela avisa se faltar confirmação e preserva o acesso para corrigir a escolha.

## RC5 · revisão privada R2 · 17/12/2026

- Corrigida a perda de históricos concorrentes pela espera limitada antes da conexão ao serviço. Mantidos os limites de rede e as autorizações.
- Reservado tempo para devolver evidências quando uma fonte demora. Adicionado aviso explícito de redirecionamento bloqueado.
- Adicionados testes de quatro análises concorrentes, cancelamento e preservação de alerta durante timeout de outra fonte.

## RC5 · 17/12/2026 · revisão privada sem publicação

- Separadas as ações de análise online e passiva. O modo online investiga o destino confirmado com HEAD e consultas históricas. GET, parâmetros, confirmação sensível e revelação integral permanecem restritos à análise personalizada.
- Adicionados resumo em linguagem simples, alerta sobre escopo, motivo de interrupção e relatório técnico expansível. O resumo copiável inclui idade válida em dias.
- O serviço de históricos verifica configuração e bloqueio temporário antes da reserva da cota externa. Autorizações continuam sendo de uso único.
- Atualizados o registro do produto, a validação e o roteiro para o iPhone. A versão modificada ainda precisa de homologação local.

## RC5 private candidate · 2026-12-16

- Enabled the private gateway via explicit operator opt-in with per-operation consent, an optional HTTPS loopback relay, bounded logs and separate volumes for access tokens and provider credentials.
- Fixed the Debian package installation and refreshed the pinned nftables packages. Preserved the default offline profile and the legacy release hold.
- Rejected duplicate JSON keys and bounded worker generation reads. Preserved the observed chain on malformed redirect headers. Added provider HTTP status, signal attribution and score display.
- Added Edge desktop and mobile-width verification plus regression tests for consent, privacy, readiness and neutral evidence.

## RC5 privada · 16/12/2026

- O gateway online exige ativação explícita, filtro de rede e autorização por operação. A porta HTTPS opcional usa loopback. Tokens de acesso e chaves de histórico ficam em volumes separados.
- Corrigidos o build Debian, os pacotes do nftables, a leitura da geração, a ambiguidade de consentimento e a perda de saltos em destinos inválidos.
- A interface identifica a fonte dos sinais e exibe pontuação e erros HTTP. Novos ensaios cobrem a largura de celular, desktop e a distinção entre relatório neutro e evidência favorável.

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
