# Implantação e reconstrução

## Instalação, atualização e encerramento

Execute os comandos do [README](../README.pt-BR.md) na árvore da candidata, com Docker Engine 28 ou mais recente, Compose e Buildx em Linux/amd64. O Dockerfile fixa a base oficial Python/Debian pelo digest da plataforma. Os locks separam runtime e desenvolvimento e registram versões e hashes exatos das wheels. O build confere as versões de glibc, OpenSSL, zstd e passwd na base fixada. Após a instalação, elimina pip e ensurepip das imagens finais de execução e de testes. Ao atualizar, revise em conjunto o digest, as verificações dos pacotes e os dois arquivos de lock.

Para verificar uma instalação limpa, use o build do Compose com --no-cache e inicie com --no-build e --wait. Timestamps e atestações podem mudar o ID de uma imagem mesmo com insumos fixados. Para atualizar, use uma tag revisada, reconstrua, execute a suíte sem rede e confira a saúde. Use Compose stop para parar e Compose down --volumes para remover. Reutilize nome do projeto, overlays e arquivo de ambiente explícito. Execute a limpeza somente no projeto pretendido.

## Compartilhamento opcional

Use arquivo de configuração privado baseado em .env.example. Defina origem HTTPS sem caminho, porta e bearer aleatório para análise. Use outro bearer para operações externas apenas quando necessário. Injete segredos em execução e mantenha tokens e chaves fora do build, arquivo de distribuição e Git. Os caminhos das chaves e certificados devem ser absolutos, fora da árvore candidata e acessíveis somente ao serviço e administradores necessários.

TLS nativo usa LINKGUARD_TLS_CERT_FILE e LINKGUARD_TLS_KEY_FILE. O certificado deve cobrir a origem configurada:

    docker compose --env-file .env.shared -f compose.yaml -f compose.shared.yaml -f compose.tls.yaml up -d --no-build --wait

Com terminador TLS local aprovado, defina explicitamente LINKGUARD_TRUST_LOCAL_TERMINATOR=true:

    docker compose --env-file .env.shared -f compose.yaml -f compose.shared.yaml up -d --no-build --wait

O proxy deve usar o loopback IPv4 do host, preservar Host e Origin e substituir os cabeçalhos encaminhados por uma única indicação X-Forwarded-Proto: https. Identidades e IPs encaminhados não concedem acesso. Processos com acesso à porta local pertencem ao perímetro de confiança. Preserve o bearer, as ACLs e o caminho raiz. O Tailscale Serve em HTTPS pode integrar-se por upstream TCP no loopback quando a versão instalada preservar esse contrato. Valide o proxy antes de colocá-lo em operação. [Documentação do Serve](https://tailscale.com/docs/reference/tailscale-cli/serve) · [Tratamento do upstream no Tailscale](https://raw.githubusercontent.com/tailscale/tailscale/main/ipn/ipnlocal/serve.go)

## Controles da borda e do host

- Somente a borda publica uma porta em 127.0.0.1. O backend usa rede none e socket Unix privado. No Docker Desktop, o encaminhamento da porta para a VM alcança a borda sem dar rede ao backend. [Publicação de portas Docker](https://docs.docker.com/engine/network/port-publishing)
- A borda limita 64 cabeçalhos e 16 KiB de bytes de cabeçalho processados, 64 KiB de corpo antes do encaminhamento e 128 KiB de resposta upstream. Usa um worker, limite de conexões/tarefas de 16, backlog 64, keepalive de três segundos e prazo de 15 segundos. A aplicação mantém limites próprios por operação. Aplique limites equivalentes ou mais restritivos no proxy. Handshakes e requisições rejeitadas pelo parser podem terminar antes de uma resposta da aplicação.
- Os dois serviços usam UID/GID sem root, capacidades descartadas, no-new-privileges, raiz somente leitura, 0,5 CPU, 256 MiB e 64 PIDs. Healthchecks conferem o backend por socket e a disponibilidade da borda. Preserve a titularidade do volume e restrinja a montagem aos dois serviços.
- O driver local do Docker mantém até três arquivos de 10m cada. A política local é por tamanho e quantidade. Para coleta externa, sanitize antes de persistir, proteja o acesso e configure expiração de até sete dias. Aplique a mesma política ao proxy. Compose down remove os containers e seus logs locais.
- Inspeção ativa e provedores ficam indisponíveis nos perfis sem saída. O acesso online exige resolvedor aprovado, HTTPS controlado, pinning e TLS preservados e bloqueio de redes privadas, compartilhadas, link-local, de metadados e especiais. O firewall da borda no host ou VM está fora desta receita. Verifique as diferenças do Docker Desktop em vez de presumir regras do host Linux.

## Condição para egress seletivo

Na ausência de LINKGUARD_OFFLINE, o aplicativo assume true. Para operação online use o [gateway privado](gateway.pt-BR.md). O fluxo legado continua bloqueado mesmo com LINKGUARD_OFFLINE=false. Os perfis Compose padrão e compartilhado mantêm o backend offline. A suíte usa prova de egress e provedores simulados.

## Laboratório legado com compose.online.yaml

O overlay online usa duas bridges dedicadas no Linux e mantém o socket Unix entre os serviços. O [procedimento de egress e a matriz de homologação](rc5-egress.pt-BR.md) descrevem instalação, prova, revogação e rollback. O operador instala a política fechada antes de conectar os serviços. O emissor administrativo consulta as regras e autorizações temporárias do nftables no host e nos dois namespaces antes de responder ao nonce do aplicativo. Os ensaios de isolamento dispensam credenciais de provedores.

O aceite desse overlay legado continua pendente. Os ensaios de pacotes no WSL2 cobriram a família inet e constataram a indisponibilidade da família bridge. Encaminhamento pelo Engine, NAT do Docker, ingresso remoto e operações autenticadas com provedores integram a matriz de homologação.

| Snapshot | Fonte | SHA-256 |
|---|---|---|
| Public Suffix List, 2026-12-01 | [Public Suffix List](https://publicsuffix.org/list/public_suffix_list.dat) | dc6d52a97cb663101062f9448d2180900a6c328c20d2c27407626d59e67488a3 |
| RDAP DNS bootstrap, 2026-11-20 UTC | [IANA](https://data.iana.org/rdap/dns.json) | 85c09e5c0ddeb09fe657aefc122d48ddb66ca20dc30ea7f6035d4dee849bd49d |
