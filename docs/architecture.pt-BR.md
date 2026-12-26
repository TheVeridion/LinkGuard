# Arquitetura e modelo de ameaças

## Perfil offline do Compose

O host publica apenas a borda no loopback IPv4. Ela aceita as três rotas da aplicação e as encaminha ao socket Unix do backend. O Docker dá ao backend um namespace separado, com apenas loopback, sem portas publicadas. O diretório do socket pertence ao UID/GID 10001 e tem modo 0770. A borda monta o volume somente para leitura. O volume é exclusivo dos dois serviços.

    Navegador ou terminador TLS aprovado -> loopback do host -> borda -> socket Unix -> backend sem rede

O launcher TCP mantém as verificações da etapa 2. O launcher do container reconhece o peer apenas no socket Unix privado. A borda preserva Host e Origin para validação, limita cabeçalhos e corpo e descarta cabeçalhos encaminhados do cliente. No TLS nativo, deriva a indicação HTTPS da conexão TLS. Com um terminador local explicitamente confiável, exige uma única indicação HTTPS no caminho publicado em loopback. Endereços ou identidades encaminhados não concedem autorização.

| Ameaça | Controle e limite |
|---|---|
| Acesso direto ao backend | Ausência de listener TCP e publicação. O socket é privado. Administradores Docker e processos com acesso ao volume integram o perímetro de confiança. |
| Rebinding e origens indevidas | Host e Origin exatos, tipo de conteúdo, metadados de origem e bearer no modo compartilhado. O modo local confia nos processos com acesso à sua porta de loopback. |
| SSRF | Política de endereços da aplicação, pinning e backend Docker com rede none. A borda permanece na bridge para ingresso e usa upstream Unix fixo. O firewall do host para uma borda comprometida permanece pendente. |
| Exaustão | Limites de cabeçalhos, corpo, conexões e prazo na borda. Limites e quotas da aplicação por processo. |
| Exposição de dados | Cabeçalhos, resultados e logs mínimos. Terminadores autorizados podem ver a requisição. Sua configuração e persistência requerem revisão. |

## Gateway privado da RC5

O Compose padrão mantém o backend sem rede. No [gateway privado](gateway.pt-BR.md), uma autoridade HTTPS emite mandatos de uso único. Serviços distintos fazem navegação e histórico sob filtros IPv4 no namespace de cada serviço e no perímetro. O backend se comunica por sockets Unix e continua sem rede.

## Controles pré-release

O launcher cria o socket Unix com modo 0660 em diretório próprio com modo 0770. Recusa links simbólicos, arquivos de terceiros e sockets ativos. Só substitui socket obsoleto do usuário após conferir que ele deixou de atender. O healthcheck percorre a borda, com TLS e verificação de hostname no perfil nativo. A borda cancela o upstream quando o cliente desconecta. Uma operação já aceita pelo provedor não pode ser revogada por esse mecanismo.

A borda recusa metadados ambíguos de enquadramento e reconstrói o enquadramento para o upstream Unix. O parser HTTP e o TLS podem consumir recursos antes da admissão. A entrada remota precisa de limites de conexões, handshake e cabeçalhos iniciais no proxy confiável. O laboratório não usou reproduções de request smuggling nem campanha de carga.

Um processo que alcança a publicação local pode fornecer seu próprio marcador de encaminhamento. O perfil com terminador confia nessa fronteira local e ainda exige autorização da origem e bearer. A indicação HTTPS não autentica o solicitante. O TLS nativo usa o esquema da conexão. O Tailscale Serve real precisa preservar esse contrato e aplicar sua política de acesso.
