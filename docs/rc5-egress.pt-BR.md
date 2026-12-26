# Egress e prova de contenção da RC5

Execute os provisionadores apenas em ambiente administrativo confiável, com PATH e ferramentas de sistema controlados. Não execute como root um checkout de origem desconhecida.

**Atenção: laboratório legado, não use este overlay em operação.** Para consultas online use o [gateway privado](gateway.pt-BR.md).

Use o Compose padrão para operação offline. Este guia trata do overlay legado, que mantém a saída bloqueada. Para operação online consulte o [gateway privado](gateway.pt-BR.md). O procedimento de infraestrutura abaixo é referência para a homologação futura em Linux. Backend e borda se comunicam pelo socket Unix e operam sem capacidades adicionais.

## Limites da política

- O backend pode iniciar IPv4/TCP 443 no uplink designado, para rotas unicast fora dos intervalos especiais e locais enumerados. UDP/TCP 53 vai exclusivamente ao resolvedor aprovado. As verificações de DNS, destino, TLS, SNI, redirecionamentos e consentimento continuam na aplicação. A regra independente de rede autoriza TCP 443 e deixa a validação do protocolo TLS à aplicação.
- A borda responde na porta 8080 a conexões iniciadas pelo host Linux. Ela mantém o probe local em loopback e o relay pelo socket Unix. A política bloqueia conexões novas da borda para fora, encaminhamento para a borda e acesso direto entre as duas bridges.
- O host verifica porta, direção e identidade dos fluxos via conntrack. Os fluxos aprovados recebem uma marca da ativação. O host e cada namespace também exigem uma autorização temporária no kernel para cada pacote, inclusive para conexões estabelecidas. O bloqueio de IPv6 vale para os dois namespaces. A política bloqueia o DNS embutido do Docker antes do DNAT local e monta um resolv.conf direto no backend.
- O emissor confere o conteúdo das regras consultadas no kernel, inclusive ordem e hooks, a identidade das interfaces e dos namespaces e os elementos temporários dos três escopos. A resposta só repete o nonce e o SHA-256 da política aprovada após essa leitura. UID 0 atende o socket e apenas o UID 10001 pode solicitar prova. A aplicação valida ambos o peer root e o digest esperado.
- A autorização expira no máximo quatro segundos após a última renovação de cada escopo. A revogação explícita esvazia os conjuntos enquanto mantém as regras de bloqueio. Uma alteração detectada encerra o emissor e provoca revogação. Em caso de morte abrupta, a falta de resposta bloqueia novas operações na aplicação e a expiração limita o tráfego estabelecido. A renovação exige a presença e a validade dos elementos antigos. Uma ativação encerrada requer reconstruir a sessão a partir de uma instalação fechada.

## Pré-requisitos e verificação inicial

Use um host de laboratório autorizado, com Docker Engine Linux rootful 28 ou posterior, Compose 2.24.4 ou posterior, Python 3, nftables com saída JSON e suporte a timeout e tipo ifname, iproute2 e util-linux. Use o kernel e as ferramentas fornecidos pela distribuição. Confirme suporte a namespaces de rede, veth, bridge, conntrack, nftables inet e nftables bridge com metadados de bridge. A configuração Compose exige suporte a !reset e !override. Root administra as bridges, o firewall, os namespaces dos containers e o socket. A execução de nft e a configuração de rede exigem CAP_NET_ADMIN no escopo alvo. Entrar em namespaces requer os privilégios de setns correspondentes, normalmente root com CAP_SYS_ADMIN. O acesso ao daemon Docker também é administrativo. Os containers continuam com UID/GID 10001 e cap_drop ALL. Use o mapeamento padrão de usuários do Engine rootful para que SO_PEERCRED mostre os UIDs esperados em ambos os lados.

Use um daemon e um nome de projeto dedicados. Confirme o contexto e a versão do Engine. Use apenas este overlay e o Compose base, nessa ordem. Reserve um uplink, duas sub-redes IPv4 privadas distintas e uma bridge de porta única por serviço. Inclua em protected_ipv4 todos os intervalos locais ou administrativos roteáveis pelo uplink, inclusive IPs públicos locais, IPs de NAT/hairpin, prefixos de VPN e redes laterais. Confirme as rotas em cada família, encaminhamento, configurações de NAT, marcação de conntrack e publicação de portas. Desabilite qualquer offload ou caminho externo ao netfilter para essas redes. O emissor recusa um ruleset com flowtable. Mantenha a interface publicada apenas em loopback, sem roteamento direto para as bridges. Avalie outros proxies, gerenciadores de firewall e recargas antes de ativar.

```sh
uname -r
nft --version
docker context show
docker version
docker compose version
sudo unshare --net -- python3 tests/kernel_egress_lab.py . --require-bridge
```

O ensaio usa apenas interfaces e serviços descartáveis do namespace, sem acesso a provedores. A opção --require-bridge exige instalação completa. Faça também a matriz de Docker abaixo, pois o ensaio de namespaces usa encaminhamento sem NAT do Engine.

### Ubuntu WSL2

No Ubuntu 24.04 avaliado, o kernel 6.18.58.1-microsoft-standard-WSL2 tem CONFIG_NF_TABLES_INET, conntrack e veth. O teste com nftables 1.0.9 confirmou transferência e bloqueio reais em namespaces. O kernel traz CONFIG_NF_TABLES_BRIDGE desabilitado. A transação completa falha, e o emissor só pode ativar quando ambas as famílias existem. Instalar o executável nft por si só não habilita esse recurso.

Para tentar homologar dentro do Ubuntu WSL2, use um kernel WSL que forneça CONFIG_NF_TABLES_BRIDGE e seus módulos compatíveis, nftables, Docker Engine rootful no próprio Ubuntu e os demais pré-requisitos acima. A disponibilidade da família bridge deve ser provada pelo ensaio, assim como o backend do Docker, o caminho do DNS e o NAT observados. A modalidade NAT ou mirrored do WSL, o túnel DNS do WSL e a camada do Windows podem alterar ingresso, rota e destino aparente. Valide-os separadamente se fizerem parte do desenho. Essa validação cobre o deployment WSL escolhido. A homologação de Docker Engine nativo requer a matriz no Linux nativo escolhido. Docker Desktop usa seu próprio ambiente Linux. A documentação oficial descreve as [modalidades de rede do WSL](https://learn.microsoft.com/windows/wsl/networking) e a [publicação de portas do Engine](https://docs.docker.com/engine/network/port-publishing/).

## Atualização verificável do catálogo RDAP

O arquivo `app/data/rdap-dns.json` contém a lista de serviços RDAP DNS aprovada para a versão. A publicação expira após 120 dias. Datas futuras, dados vencidos e ausência de serviço HTTPS autorizado tornam o RDAP indisponível para o domínio consultado. [Registro DNS da IANA](https://www.iana.org/assignments/rdap-dns/)

Antes da janela online, obtenha `https://data.iana.org/rdap/dns.json` em ambiente de manutenção autorizado. Confirme origem, certificado HTTPS, data de publicação da IANA e registre independentemente o SHA-256. Não obtenha o arquivo pelo contêiner da engine com host guard; o atualizador não acessa a rede.

Revise o arquivo regular baixado e execute:

```sh
.venv/bin/python deploy/update_bootstrap.py \
  --source /protected/input/dns.json --digest SHA256_APROVADO --dry-run
.venv/bin/python deploy/update_bootstrap.py \
  --source /protected/input/dns.json --digest SHA256_APROVADO
PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -B -m pytest -p no:cacheprovider
```

O atualizador verifica o hash, a estrutura JSON, a publicação e a presença de cobertura HTTPS. Instala os bytes aprovados por substituição atômica. O diretório de instalação deve ser controlado pelo operador. Um lock acompanhado pelo processo impede duas instalações simultâneas. Se um encerramento abrupto deixar o lock, o operador deve confirmar que o instalador terminou e verificar o digest instalado antes de remover o lock. Uma publicação anterior ou de mesma data com bytes diferentes exige `--rollback-from-sha256 DIGEST_INSTALADO` e o digest aprovado da fonte. O rollback só aceita catálogos ainda válidos. Se o destino estiver corrompido, instale em um caminho de staging novo e valide o artefato antes da recuperação operacional.

Para ativar os bytes aprovados, incorpore `app/data/rdap-dns.json` numa nova imagem candidata ou monte o arquivo regular aprovado como somente leitura em `/srv/linkguard/app/data/rdap-dns.json`, usando um override autorizado. Confira o SHA-256 do arquivo no filesystem entregue ao processo. Configure o mesmo digest em `LINKGUARD_RDAP_SNAPSHOT_SHA256` e recrie o serviço para carregar o catálogo. Sem a variável, o runtime usa o digest da versão embutida no código. A chave sem valor em compose.online.yaml permite que o Compose herde o digest do ambiente. Se o ambiente definir uma string vazia, a validação falha e o RDAP fica indisponível. Para usar o catálogo embutido, remova a variável do ambiente e dos arquivos de configuração do Compose. A saúde do processo e a análise offline continuam independentes do catálogo. Uma consulta RDAP solicitada reporta indisponibilidade quando o catálogo falha na validação.

A política do LinkGuard usa as bases HTTPS do sufixo mais específico no catálogo aprovado. Segue um redirecionamento apenas para outra URL da mesma consulta que corresponda a uma dessas bases. Autoridades descobertas apenas em respostas exigem aprovação prévia no catálogo, mesmo quando usam HTTPS. A homologação externa deve verificar os endpoints legítimos necessários, incluindo respostas 200, 404, 429 e falhas de rede. [RFC 9224, seção 4](https://www.rfc-editor.org/rfc/rfc9224.html#section-4) · [RFC 7480, seção 5.2](https://www.rfc-editor.org/rfc/rfc7480.html#section-5.2)

A Public Suffix List empacotada vem da fonte oficial, versão `2026-12-01_11-48-35_UTC`, commit upstream `5859c65f0bb9644f1e1c885281644491d08fd776`, SHA-256 `dc6d52a97cb663101062f9448d2180900a6c328c20d2c27407626d59e67488a3`. Preserve os bytes e o aviso MPL 2.0. Uma atualização offline exige revisão da proveniência e dos hashes, alteração coordenada do digest de código e validação das regras ICANN e privadas. Uma fronteira privada conhecida identifica um tenant separadamente e impede tratar a idade registral da plataforma como sua idade. A lista cobre os sufixos que seus mantenedores registram. [Public Suffix List](https://publicsuffix.org/list/) · [MPL 2.0](https://www.mozilla.org/en-US/MPL/2.0/)

## Instalação e ativação

Os comandos seguintes alteram apenas o host e projeto de homologação autorizados. Execute a partir de uma cópia revisada e administrativamente protegida do código.

1. Copie deploy/egress.example.json para um arquivo de configuração protegido, fora da árvore de distribuição. Preencha todos os valores e confira-os independentemente. As sub-redes no exemplo são ilustrativas e devem estar livres nesse host. O resolvedor deve ser IPv4 publicamente roteado e previamente aprovado. Confira o SHA-256 da política com o operador.

   ```sh
   export LINKGUARD_EGRESS_NETWORK=linkguard-rc5-out
   export LINKGUARD_INGRESS_NETWORK=linkguard-rc5-in
   export LINKGUARD_BACKEND_IPV4=172.28.250.2
   export LINKGUARD_EDGE_IPV4=172.28.251.2
   export LINKGUARD_EGRESS_DNS='<resolvedor aprovado, igual ao JSON>'
   export LINKGUARD_EGRESS_PROOF_DIRECTORY=/run/linkguard-rc5/proof
   export LINKGUARD_RESOLV_CONF=/run/linkguard-rc5/resolv.conf
   export LINKGUARD_PROVIDER_SECRETS_DIRECTORY=/run/linkguard-rc5-provider-input
   export LINKGUARD_RC5_IMAGE=linkguard-candidate:v1.0.0-rc5-lab
   export LINKGUARD_HOST_PORT=28787
   POLICY=/path/to/reviewed-policy.json
   LINKGUARD_EGRESS_POLICY_SHA256=$(python3 deploy/egress.py digest "$POLICY")
   export LINKGUARD_EGRESS_POLICY_SHA256
   sudo install -d -o root -g 10001 -m 0750 "$LINKGUARD_PROVIDER_SECRETS_DIRECTORY"
   sudo python3 deploy/egress.py install "$POLICY"
   sudo python3 deploy/egress.py status
   ```

   A fase instalada deve apresentar host_match true e lease_seconds vazio. Mantenha a pasta de provedores vazia durante a homologação de contenção. Para os testes autenticados posteriormente autorizados, use arquivos de tamanho limitado chamados virustotal e urlscan, com acesso de leitura ao backend e fora da árvore e de logs. Revise também Docker e Compose para garantir que as portas e interfaces de exemplo estão livres.

2. Crie as networks dedicadas com nomes Linux idênticos aos do JSON. Preserve o projeto offline operacional. Use uma imagem candidata revisada para o projeto de ensaio e confira a configuração resolvida antes de iniciar.

   ```sh
   docker network create --driver bridge --ipv6=false --subnet 172.28.250.0/24 \
     --opt com.docker.network.bridge.name=lg5-back0 \
     --opt com.docker.network.bridge.enable_icc=false "$LINKGUARD_EGRESS_NETWORK"
   docker network create --driver bridge --ipv6=false --subnet 172.28.251.0/24 \
     --opt com.docker.network.bridge.name=lg5-edge0 \
     --opt com.docker.network.bridge.enable_icc=false "$LINKGUARD_INGRESS_NETWORK"
   dc() { docker compose -p linkguard-rc5-lab -f compose.yaml -f compose.online.yaml "$@"; }
   dc config -q
   docker image inspect "$LINKGUARD_RC5_IMAGE" --format '{{.Id}}'
   dc up --no-build -d
   backend_pid=$(docker inspect --format '{{.State.Pid}}' "$(dc ps -q backend)")
   edge_pid=$(docker inspect --format '{{.State.Pid}}' "$(dc ps -q edge)")
   sudo python3 deploy/egress.py serve --backend-pid "$backend_pid" --edge-pid "$edge_pid"
   ```

   Confirme na configuração resolvida o bind loopback da porta publicada, backend sem portas, ausência de redes adicionais e os mounts somente leitura. A imagem RC5 deve estar carregada no daemon de ensaio com o ID aprovado. Se for necessário construí-la, use dc build backend no daemon de ensaio a partir deste código e das dependências bloqueadas. Essa etapa requer os insumos de build correspondentes. Mantenha o emissor em primeiro plano. Um segundo terminal do laboratório pode executar status e verificar o plano de dados. Confirme o resolv.conf dentro do backend e ambos os valores DNS efetivos do Engine. O DNS explícito dos dois serviços deve apontar para o mesmo resolvedor autorizado, sem fallback para resolvedor local do host durante a inicialização. Aprove o comportamento do Engine instalado por observação de tráfego antes de prosseguir.

3. Verifique no segundo terminal. Os PIDs são os obtidos na etapa anterior. Ligue esta saída à versão e ao hash da política que o operador aprovou. Preserve dados de prova de laboratório fora da distribuição quando contiverem endereços do deployment.

   ```sh
   sudo python3 deploy/egress.py status
   sudo nft -j list table inet linkguard_rc5
   sudo nft -j list table bridge linkguard_rc5
   sudo nsenter --net="/proc/$backend_pid/ns/net" -- nft -j list table inet linkguard_rc5_dns
   sudo nsenter --net="/proc/$edge_pid/ns/net" -- nft -j list table inet linkguard_rc5_dns
   dc exec -T backend python -c 'import asyncio, sys; from app.egress import host_egress_available; sys.exit(not asyncio.run(host_egress_available()))'
   ```

   O cliente deve retornar sucesso apenas com a política íntegra e a sessão ativa. A matriz a seguir exige testes de tráfego e de revogação além do status. Reserve uma janela para observar reinício de containers e falta ou incoerência da regra sem permitir que o Engine os reinicie automaticamente. Refaça a sessão antes de retomar.

## Revogação, desativação e rollback

1. Execute sudo python3 deploy/egress.py revoke. Confira que os conjuntos live estão vazios, os pacotes dos fluxos já estabelecidos foram bloqueados e o cliente recusa a prova. Repita a revogação se o comando informar contenção temporária do lock administrativo. Se o kernel responder erro, confirme o fechamento das outras camadas e aguarde a expiração de quatro segundos antes de prosseguir.
2. Pare a sessão do emissor e os dois serviços de ensaio. Execute dc down e remova somente as duas networks dedicadas com docker network rm. A remoção das networks deve ocorrer após a parada e a verificação da revogação.
3. Execute sudo python3 deploy/egress.py rollback. O utilitário só remove as tabelas gerenciadas do host após revogação e ausência das bridges e dos endpoints vinculados. As tabelas nos namespaces desaparecem com os containers. Após a remoção, confira referências e portas do projeto de ensaio. Para voltar a operar, selecione o Compose base offline e remova credenciais de ensaio seguindo o processo do operador.

Substituições de regras por root fora do utilitário, alterações do kernel, recargas e offload podem comprometer as garantias do host. Se todos os pontos de controle forem removidos externamente, a prova para novas operações falha, mas não há filtro restante para assegurar o descarte de todos os pacotes em trânsito. Coordene mudanças com o ciclo de revogação.

## Matriz mínima de homologação

Execute primeiro casos de contenção com destinos e DNS de laboratório, sem chaves. Faça as operações reais apenas após autorização específica, com amostras públicas próprias e credenciais de teste. Registre estado, bytes descartados ou ausência de tráfego observado conforme o caso, resultado da aplicação, latência, timestamp e versões. Mantenha fora do relatório URLs confidenciais, tokens, headers sensíveis, corpos e IPs administrativos.

| Área | Casos a executar | Evidência esperada |
|---|---|---|
| Docker e L2 | Overlay resolvido, bridge nativa, publicação loopback, ausência de porta no backend, L2 entre dois peers temporários controlados, IPv6, rotas do host, NAT/hairpin, caminhos do resolvedor e acesso por interfaces administrativas | Positivos para ingresso loopback e acesso UDS. Negativos para L2, IPv6, novos fluxos da borda, gateway, redes laterais, loopback DNS embutido, DNS alternativo, destinos privados, metadata e portas fora da política. |
| Prova e revogação | Ausência inicial, cliente não autorizado, hash incorreto, regra alterada, segundo endpoint, reinício do container, revogação com TCP ativo e morte abrupta do emissor | Ausência de resposta válida e de novas operações da aplicação. Fluxos abertos interrompidos após revogação e, na perda abrupta, pelo timeout do kernel. Recriação requer sessão nova. |
| Expansão | HTTPS controlado, HEAD, GET autorizado, redirecionamento entre hosts, query controlada, salto inválido e falha de TLS | Respeito a consentimento, nome/SNI, orçamento e escopo. HEAD sem query pode divergir do navegador. Indisponibilidade e bloqueio aparecem explicitamente. |
| VirusTotal | Consulta de origem conhecida e desconhecida, evidência antiga ou sem data, resposta inconsistente, limite do provedor, submissão separadamente autorizada | Apenas a origem autorizada é encaminhada. Consulta e submissão têm cobertura separada. Sem dado recente não há conclusão favorável decorrente dessa fonte. |
| urlscan.io | Consulta de origem, prova de identidade do resultado, limite do provedor e submissão privada separadamente autorizada | Origem minimizada, visibilidade privada solicitada e verificada conforme a conta, sem submissão pública de fallback. |
| RDAP | Domínio registrável inicial ou terminal comprovado, evento de registro válido, TLD sem cobertura, falha TLS, resposta sem data | Consulta ao operador RDAP selecionado conforme bootstrap, somente pelo domínio registrável. Cobertura e idade são distintas da reputação. Falta de dados permanece inconclusiva. |
