# Implantação e reconstrução

## Instalação, atualização e encerramento

Execute os comandos do [README](../README.pt-BR.md) na árvore da candidata, com Docker Engine 28 ou mais recente, Compose e Buildx em Linux/amd64. O Dockerfile fixa a base oficial Python/Debian pelo digest da plataforma. Os locks separam runtime e desenvolvimento e registram versões e hashes exatos das wheels. O build aplica uma atualização de segurança zstd do Debian com versão exata e SHA-256. O pip é fixado por hash para build e testes e é removido, junto com ensurepip, do sistema de arquivos do container final.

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
- Inspeção ativa e provedores ficam indisponíveis nos perfis sem saída. Egress futuro exige resolvedor aprovado, HTTPS controlado, pinning e TLS preservados e bloqueio de redes privadas, compartilhadas, link-local, de metadados e especiais. O firewall da borda no host ou VM está fora desta receita. Verifique as diferenças do Docker Desktop em vez de presumir regras do host Linux.

## Condição para egress seletivo

Na ausência de LINKGUARD_OFFLINE, o aplicativo assume true. Habilitar operações de rede no aplicativo exige o valor explícito LINKGUARD_OFFLINE=false e as permissões já exigidas por operação. Os perfis Compose distribuídos impõem o modo offline. Esta candidata não inclui perfil online validado de Compose. Mantenha a rede do backend desativada. No Docker Desktop, conectar o backend a uma bridge comum ou presumir que o firewall do Windows governa todo o tráfego do Linux removeria a fronteira. A menor alternativa verificável é um backend isolado em Docker nativo Linux, com política gerenciada existente de egress IPv4/IPv6, DNS aprovado e testes de bloqueio de destinos não públicos e de metadados. Preserve o ingresso Unix e o pinning. A candidata não instalou firewall nem proxy.
