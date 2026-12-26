# Validation / Homologação

## RC5 perimeter follow-up - 2026-12-25

The perimeter supervisor now disables the inherited backend socket health check because the perimeter does not host that socket. The acceptance test asserts that Docker reports `["NONE"]`. Using the unchanged candidate image `sha256:05c635b529e26d6ea23c34b798479207dd74d0336205421590f75d1e6d84f885`, the controlled gateway acceptance passed: fail-closed startup, TCP DNS, TLS, mixed DNS blocking, SNAT, post-DNAT protection and live/new flow revocation. Automatic recovery and cleanup on SIGTERM also passed. Both controlled runs made zero external requests.

The targeted Edge acceptance passed at 1280 and 360 pixels. The authenticated urlscan-only query for `https://example.com/`, using resolver `1.1.1.1`, returned `no_data`, recent freshness and the expected consulted origin, without a conclusive verdict or new submission. The previous transport failure did not recur; its root cause remains unconfirmed. VirusTotal, RDAP and active inspection were not repeated in this targeted run. Physical iPhone acceptance was not repeated.

The existing Docker test image ran the current application and tests mounted read-only with networking disabled: 289 Python tests passed. All 13 JavaScript regressions passed. The legacy online profile remains blocked. The Debian findings below were not rescanned in this follow-up; stable/public-service release remains outside the accepted scope.

## Complemento do aceite do perímetro da RC5 - 25/12/2026

O supervisor desativa o healthcheck herdado do socket do backend, que não existe no perímetro. O teste confirma que o Docker informa `["NONE"]`. Na imagem candidata inalterada identificada acima, passaram o aceite de partida fechada, DNS TCP, TLS, bloqueio de DNS misto, SNAT, proteção após DNAT, revogação de conexões existentes e novas, recuperação automática e limpeza por SIGTERM. Os dois ensaios controlados fizeram zero requisições externas.

O aceite direcionado no Edge passou nas larguras 1280 e 360 pixels. A consulta autenticada exclusiva do urlscan para `https://example.com/`, com resolvedor `1.1.1.1`, retornou `no_data`, dados recentes e a origem consultada esperada, sem veredicto conclusivo ou nova submissão. A falha de transporte anterior não se repetiu; sua causa não foi comprovada. VirusTotal, RDAP, inspeção ativa e teste físico no iPhone não foram repetidos.

Na imagem de testes Docker existente, com aplicação e testes atuais montados somente para leitura e rede desativada, passaram 289 testes Python. Passaram os 13 testes JavaScript. O perfil online legado continua bloqueado. Os achados Debian abaixo não foram reavaliados nesta rodada; versão estável e serviço público permanecem fora do escopo aceito.

## RC5 review follow-up / Após a revisão da RC5 - 2026-12-22

The static review covered the earlier source snapshot `42c882c5`. The UI changes below came afterwards. With networking disabled, 289 Python tests passed in the existing test image with the updated application mounted read-only. All 13 JavaScript tests passed with a simulated DOM, including two new cases for blocked submission and malformed manual consent. The rebuilt Linux/amd64 runtime retained the online release hold. An offline Trivy scan with the same database reproduced the Debian findings below and found no Python package vulnerabilities. Gateway acceptance, browser checks, physical iPhone testing and live provider queries were not repeated for this revision.

A revisão estática cobriu a versão anterior `42c882c5`. Depois dos ajustes na interface, passaram 289 testes Python na imagem de testes existente, sem rede e com a aplicação atualizada montada para leitura. Passaram os 13 testes JavaScript com DOM simulado, incluindo dois novos casos para falta de consentimento e JSON inválido. A imagem Linux/amd64 reconstruída manteve a trava do perfil online legado. A nova varredura offline com a mesma base Trivy reproduziu os achados Debian abaixo e não apontou vulnerabilidades nos pacotes Python. Esta revisão não repetiu o aceite do gateway, os testes de navegador e iPhone físico nem as consultas reais aos provedores.

## Security refresh — 2026-12-22

The updated Linux/amd64 candidate passed 289 Python tests and 11 JavaScript tests. Gateway checks covered controlled network fixtures, automatic recovery, TLS, Edge at 1280 and 360 pixels and an authorized HTTPS redirect (302 to 200). The earlier integration run below covers live provider lookups. Provider requests and physical iPhone checks were not repeated on this build.

Trivy 0.77.0 with the 2026-12-22 01:12 UTC database reported 211 Debian findings across 112 distinct CVEs in the final runtime. Of these CVEs, 15 were high, 43 medium, 35 low and 19 unclassified. No critical finding or fixed version for the remaining findings was reported. No Python finding was reported in either final image. These results apply to the scanned final filesystems. The base and intermediate build stages include packaging tools.

The findings require follow-up as Debian publishes fixes. Use the documented loopback and private gateway profiles. Do not grant additional privileges to the application or expose it as a public service. A package finding alone does not establish whether a request can reach the affected code.

## Atualização de segurança — 22/12/2026

A candidata Linux/amd64 passou em 289 testes Python e 11 JavaScript. Os ensaios do gateway incluíram rede controlada, recuperação automática, TLS, Edge a 1280 e 360 pixels e redirecionamento HTTPS autorizado (302 para 200). As consultas reais aos provedores pertencem à integração anterior. Esta revisão não repetiu essas consultas nem o teste em iPhone físico.

O Trivy 0.77.0 com a base de 22/12/2026 às 01h12 UTC apontou 211 ocorrências Debian em 112 CVEs distintos na imagem final de execução. São 15 de gravidade alta, 43 média, 35 baixa e 19 sem classificação. O relatório não indicou ocorrência crítica nem versão corrigida para as pendências. As duas imagens finais ficaram sem achados Python. A base e as etapas intermediárias ainda incluem ferramentas de instalação.

Acompanhe as correções do Debian. Use os perfis documentados de loopback e gateway privado. Preserve as restrições de privilégios e evite expor o aplicativo como serviço público. A presença de um pacote afetado não demonstra que uma requisição consiga acionar o código vulnerável.

## RC5 integrated acceptance — 2026-12-22

- 289 Python tests passed in the Docker test image with networking disabled.
- 11 JavaScript browser regression tests passed.
- Desktop Edge and mobile-width emulation passed for the passive profile.
- The single-instance IPv4 gateway passed perimeter acceptance and authenticated live checks for HTTPS redirect inspection, VirusTotal, urlscan.io and RDAP.
- Tests of the previous candidate on a physical iPhone were confirmed by the project owner. The exact integrated image still needs a physical-device smoke test.

The tests establish coverage of specific behaviors in the tested environment. They do not establish universal URL safety or validate arbitrary host topologies. See [architecture](architecture.md), [deployment](deployment.md) and [gateway instructions](gateway.pt-BR.md).

## Aceite integrado RC5 — 22/12/2026

- 289 testes Python aprovados na imagem de testes Docker sem rede.
- 11 testes de regressão JavaScript aprovados.
- Edge desktop e emulação de largura móvel aprovados no perfil passivo.
- O gateway IPv4 de instância única passou no aceite do perímetro e em consultas reais autenticadas de redirecionamento HTTPS, VirusTotal, urlscan.io e RDAP.
- O responsável pelo projeto confirmou os testes em iPhone físico da candidata anterior. Ainda falta o smoke test físico da imagem integrada exata.

Os ensaios demonstram comportamentos específicos no ambiente testado. Não garantem segurança universal de URLs nem validam topologias arbitrárias. Consulte [arquitetura](architecture.pt-BR.md), [implantação](deployment.pt-BR.md) e [gateway](gateway.pt-BR.md).
