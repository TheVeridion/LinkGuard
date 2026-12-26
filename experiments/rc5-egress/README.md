# Laboratório descartável de contenção RC5

O laboratório cria um roteador Linux sem uplink e quatro namespaces filhos para borda, backend, gateway e serviços sintéticos. A borda chama o backend por um socket Unix de sistema de arquivos. O backend chama o gateway por outro socket. O gateway aceita somente as duas operações de teste, uma por família IP. Ele transfere 12 KiB de conteúdo fixo a cada serviço permitido. Os endpoints são endereços reservados para documentação. Os rótulos host, LAN, tailnet, administração e metadados representam serviços de teste dentro do laboratório.

```text
                    Unix                   Unix
edge sem rede ────────────── backend sem rede ────────────── gateway
                                                           │ veth
                                                  roteador sem uplink
                                                           │ veth
                                               serviços IPv4 e IPv6
```

## Execução no Linux ou WSL2

Use Linux de laboratório autorizado, Python 3.12 ou superior, `iproute2`, `util-linux`, `procps` e `nft` com suporte a `inet`, conntrack, `veth` e as duas famílias IP. No Windows a execução integral deste laboratório ocorre dentro da distribuição WSL. Use um checkout local e confiável. O inicializador precisa de root para criar namespaces e configurar os enlaces, rotas e filtros. A execução que cria o roteador só deve começar dentro do namespace descartável.

Na raiz do checkout, a partir do shell Linux, execute o script abaixo e preserve o stdout se quiser comparar a evidência. Quando `nft` não estiver instalado na distribuição Ubuntu x86-64 usada aqui, acrescente `--nft-packages /caminho/local/autorizado` ao final da linha do Python. O diretório deve conter os três pacotes locais aprovados. Nos ensaios que usam `run.py` ou `docker_runtime.py` com arquivos locais, use `nftables` e `libnftables1` na versão `1.0.9-1ubuntu0.1`. O provisionador, `provision_acceptance.py` e `verify_private.py` usam a versão `1.0.9-1ubuntu0.2` do [guia do gateway](../../docs/gateway.pt-BR.md). Ambos usam `libnftnl11` na versão `1.2.6-2build1` para amd64. Guarde os conjuntos em diretórios separados ou preserve os nomes originais completos das duas versões. Os nomes e hashes do laboratório estão em `run.py`, que os extrai temporariamente sem instalar pacotes. Se o kernel ou os insumos não estiverem disponíveis, registre essa condição.

```sh
sudo unshare --net --mount -- /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin \
  /usr/bin/python3 -E -s -B "$PWD/experiments/rc5-egress/run.py"
```

O script recusa o namespace inicial ou com interfaces inesperadas. Após provisionar os dois enlaces, só há rotas aos pares sintéticos. A regra é aplicada ao gateway enquanto ele contém apenas loopback. Os processos operacionais usam UIDs distintos, sem capacidades e com `NoNewPrivs=1`. O laboratório encerra os processos que iniciou e aguarda a remoção assíncrona dos pares `veth`. A execução termina com o evento `completed` e apenas `lo` no roteador descartável.

## Sondagem separada do Docker Desktop

Use apenas um daemon local de laboratório autorizado e a referência já presente na instalação. O comando recusa pull e cria um contêiner descartável, sem volumes, rede ou capacidades. O script via stdin verifica a topologia local e se o processo consegue criar um socket Unix abstrato. Essa última chamada verifica a disponibilidade da primitiva, e o ensaio Linux acima testa IPC entre componentes com sockets de sistema de arquivos.

```sh
docker --host unix:///var/run/docker.sock run --rm --pull=never --network none \
  --read-only --cap-drop ALL --security-opt=no-new-privileges --user=10001:10001 \
  --pids-limit=16 --memory=64m --cpus=0.25 -i --entrypoint python \
  docker.io/library/python:3.13.18-slim-trixie@sha256:493c6c74ffc9a9c235ac232846b1fef2820e08dcdf3ac3218b31a9ca074ff66d \
  -I -B - < experiments/rc5-egress/probe_container.py
```

## Resultados de 2026-12-08

| Ensaio | Observação |
| --- | --- |
| Backend e borda | Apenas `lo`, sem rota padrão. Conexões diretas às fixtures falharam em IPv4 e IPv6. Os sockets Unix tipados entregaram operações válidas e recusaram operação desconhecida, UID indevido e acesso direto entre pares fora do desenho. |
| Gateway | As duas famílias chegaram ao destino legítimo. Os seis serviços protegidos responderam com controles positivos desde o roteador, mas cada tentativa desde o gateway falhou e incrementou o contador nftables do respectivo destino e porta. Repetido após recriar o namespace. |
| Privilégios | UIDs 21000, 21001 e 21002 com conjuntos `Cap*` zerados e `NoNewPrivs=1`. A aplicação do filtro permaneceu no inicializador. |
| Partida, falha e recuperação | Carga sintaticamente inválida falhou antes do enlace. O offline sintético ficou disponível com gateway ausente, parado, reiniciado e recriado. A operação dependente do gateway retornou indisponível quando ele faltava e recuperou após a inicialização. O antigo enlace desapareceu e a nova instância reaplicou a política. |
| TCP | O filtro de teste no destino descartou o primeiro SYN. O cliente fez uma única chamada de conexão e concluiu a transferência após retransmissão do kernel. |
| PMTUD | A MTU do enlace de saída do roteador caiu de 1.500 para 1.280 bytes. O gateway aceitou dois ICMP relacionados por família, cada transferência completou e o socket informou MTU 1.280. |
| Docker Desktop | Processo UID 10001, `lo` como única interface, sem rota IPv4 padrão, `Cap*` zerados, `NoNewPrivs=1` e socket Unix abstrato criado. |
| Regressão RC5 | 256 testes Python aprovados no laboratório de fonte versionado com arquivo e wheels locais aprovados. Três regressões JavaScript aprovadas pelo `node --test tests/browser/test_sanitized_copy.cjs`. |


## Limites e homologação posterior

O roteador estático evita NAT, redes bridge e DNS reais. O domínio do ensaio inclui um processo por papel, dois serviços permitidos e um caminho designado de ICMP. Os sockets verificam UID e permissões. O acesso ao sistema de arquivos fora dos sockets, o consentimento do usuário, o ciclo de autorização com processos concorrentes, o runtime final, o ingresso real, DNS, TLS e provedores não fazem parte da PoC. O cenário offline é sintético. O ensaio Docker cobre somente `network none`. A suite RC5 preserva a regressão de fonte e não equivale a rebuild ou homologação operacional.


## Ensaio roteado no Docker Desktop da Unidade 1

Em shell Ubuntu 24.04 x86-64 com integração Docker Desktop já disponível, use um daemon Linux local autorizado, a imagem exata presente no cache, `ip` e as bibliotecas do sistema já presentes. O script verifica os três pacotes locais `nft` pelos hashes herdados do laboratório. Nenhum pacote é instalado. Os binários e as bibliotecas vão por stdin para um tmpfs de cada auxiliar. O caminho deve apontar para o acervo aprovado que contém os três arquivos `.deb`.

```sh
/usr/bin/python3 -E -s -B experiments/rc5-egress/docker_runtime.py \
  --nft-packages /caminho/local/do/acervo-aprovado
```

O comando usa `unix:///var/run/docker.sock` do ambiente chamador, sem montar esse socket ou diretórios do host nos contêineres. Cada namespace nasce com `network none`. Os auxiliares de política usam apenas `NET_ADMIN`, compartilhando exclusivamente o namespace descartável indicado. Para mover a outra ponta de um enlace, o auxiliar recebe temporariamente visibilidade do namespace de PID de outro contêiner da mesma experiência. O roteador fica sem uplink e os destinos são reservados à documentação. O script usa nomes aleatórios, remove os próprios contêineres em caso de falha e verifica a ausência deles ao final.

O evento `completed` indica que a coleta terminou e a limpeza foi verificada. Em particular, `after_holder_stop.established_flow_survives=true` registra a **reprovação** da revogação ao parar apenas o mantenedor em namespace compartilhado. `after_gateway_removal` registra o encerramento após remover também o gateway. `single_namespace_owner_stop` mede a variante com um único detentor persistente, sem usar o caminho de encaminhamento real do Docker Desktop.
