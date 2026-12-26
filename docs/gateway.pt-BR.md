# Gateway privado da RC5

Execute os provisionadores apenas em ambiente administrativo confiável, com PATH e ferramentas de sistema controlados. Não execute como root um checkout de origem desconhecida.

Este é o caminho online da candidata para uma instalação local. O Compose padrão inicia offline. O overlay antigo `compose.online.yaml` continua bloqueado. Use o provisionador de instância única com Docker Desktop, WSL2 Ubuntu 24.04 amd64, Docker Engine 28 ou posterior, Compose, Python 3.12+, iproute2, dpkg e OpenSSL. O daemon local e os administradores do Docker precisam ser confiáveis. O ensaio usa um ambiente descartável e não instala serviços no host.

## Preparar a instalação

1. Construa na raiz do candidato com `docker build --target candidate -t linkguard-private:rc5 .`. Na distribuição local, também é possível importar o tar verificado e usar a tag importada em `--image`.
2. Baixe os três pacotes abaixo em um diretório reservado no Ubuntu com `apt-get download`. O provisionador verifica os SHA-256 antes de extrair os pacotes. Uma atualização exige rever as versões e hashes em `deploy/gateway_provision.py`.
3. Crie uma pasta privada no filesystem Linux fora do repositório, modo 0700. Use arquivos regulares de sua propriedade com modo 0600. Instale `cert.pem` e `key.pem` para a origem HTTPS escolhida, com certificado confiável no cliente. Os arquivos opcionais `virustotal` e `urlscan` contêm uma chave por arquivo, sem aspas. Só o serviço de históricos recebe essas chaves.
4. Prepare `authority.env` com uma atribuição literal por linha, sem aspas, expansão ou espaços em torno do sinal de igualdade. Gere dois valores independentes com `secrets.token_urlsafe(40)` de Python e grave-os diretamente no arquivo privado. Cada token deve conter de 43 a 128 caracteres URL-safe. O token de análise permite revisão local e inspeção. O segundo também permite histórico e RDAP. O arquivo de configuração da autoridade fica no volume privado deste serviço. Os tokens não entram no ambiente Docker pelo provisionador.

```sh
apt-get download nftables=1.0.9-1ubuntu0.2 libnftables1=1.0.9-1ubuntu0.2 libnftnl11=1.2.6-2build1
```

```dotenv
LINKGUARD_MODE=shared
LINKGUARD_BIND=127.0.0.1
LINKGUARD_TRUSTED_PROXY=127.0.0.1
LINKGUARD_SHARED_ORIGIN=https://127.0.0.1:28791
LINKGUARD_ANALYSIS_TOKEN=<substitua>
LINKGUARD_EXTERNAL_TOKEN=<substitua>
LINKGUARD_OFFLINE=false
```

## Iniciar e encerrar

Defina as variáveis de caminho e de rede no terminal Ubuntu. Use um resolvedor IPv4 aprovado e acessível pela bridge Docker. Repita `--protect` para os blocos públicos que representam recursos internos, inclusive traduções posteriores ao perímetro. Se não houver blocos adicionais, omita esse parâmetro. Revise a topologia antes de usar a rede de destino.

```sh
python3 -B deploy/gateway_provision.py --image linkguard-private:rc5 \
  --config "$diretorio_privado" --nft-packages "$acervo" \
  --resolver "$dns_ipv4" --protect "$cidr_protegido" --online --https-port 28791
```

Abra a origem configurada no navegador. Sem `--https-port` o serviço usa apenas socket Unix. A porta publicada aceita conexões em 127.0.0.1. Sem `--online` ou sem as provas de rede, o gateway não autoriza tráfego de análise. O processo em primeiro plano supervisiona os serviços. Ctrl+C ou SIGTERM revoga a saída e remove os recursos temporários. Em caso de queda do próprio host ou do daemon, revise os recursos remanescentes antes de reiniciar. Não compartilhe o socket Docker com clientes.

O celular precisa alcançar a mesma origem canônica HTTPS por um túnel privado já aprovado que transporte TLS até a porta local. O certificado deve corresponder a essa origem. Aponte o navegador para essa origem e use o token adequado. A emulação de largura móvel não verifica DNS, confiança no certificado ou conectividade de um aparelho real.

## Escolher a consulta

**Selecionar consulta completa** marca a inspeção e os serviços disponíveis. Os dois seletores passam a apontar para o destino final. Revise as opções e toque em **Analisar** para começar. Você pode mudar cada seleção antes de enviar. O atalho preserva as opções avançadas já escolhidas. Para voltar aos padrões, use **Limpar** antes de preencher os campos.

Quando um link sai de um site e termina em outro, **Inicial** consulta a origem do link colado e **Final observada** consulta a origem onde a inspeção terminou. O RDAP permite escolher o domínio separadamente. Sem destino confirmado, a consulta que depende dele fica sem cobertura.

Se o destino estiver em um parâmetro do link, a omissão padrão pode mudar o resultado. Só autorize a origem que precisa receber seus próprios parâmetros. Para enviar parâmetros ou usar GET, marque a confirmação acima de **Analisar**. Ao editar o link, a inspeção, o método ou as origens, revise a confirmação novamente. O envio do endereço observado completo ao navegador depende de outra opção. A revelação manual mostra texto.

**Somente histórico e cadastro** funciona com a inspeção desligada, seletores na entrada e os serviços de interesse marcados. VirusTotal e urlscan.io consultam relatórios existentes sobre a origem. RDAP informa dados cadastrais do domínio. Essa combinação dispensa a visita à página. Nenhum desses dados garante que o caminho específico seja seguro.

## Dados e limites

O navegador envia a URL apenas ao LinkGuard. A autoridade HTTPS valida origem e bearer e assina apenas as operações solicitadas. O backend privado usa sockets Unix e mandatos HMAC de uso único. O serviço de navegação percorre até cinco redirecionamentos HTTPS, verifica todos os endereços DNS e conecta ao IP aprovado com a identidade TLS original. Não interpreta a página ou executa scripts. Usa HEAD por padrão. GET e o envio de parâmetros às origens indicadas exigem confirmação. Até HEAD pode consumir um link descartável. O terminal representa a observação feita naquele método, com os parâmetros efetivamente enviados.

O histórico recebe apenas a origem selecionada. A escolha do terminal exige comprovante vinculado à sessão e entrada. RDAP recebe o domínio registrável. Registros recentes ou ausentes precisam ser interpretados com a cobertura e os alertas. Submissões permanecem bloqueadas como na base local. O gateway rejeita IPv6 na saída e limita cotas por processo. A configuração não cobre réplicas, hosts Docker comprometidos ou novas traduções externas.

## Reproduzir a validação

Execute `node --test tests/browser/*.cjs` e a suíte Docker do README. No Ubuntu, rode os dois comandos abaixo. O primeiro usa apenas fixtures e pode ser repetido com `--recovery`. O segundo usa Edge e Node 26 do Windows, um perfil temporário, certificado efêmero fixado à chave de teste e um token temporário. Sem as duas opções finais ele verifica a interface e a análise passiva. Com elas, realiza um GET com redirecionamento no serviço de teste HTTPBingo e consultas históricas autenticadas e RDAP de example.com. Use apenas com autorização e disponibilidade de cota. Para repetir só o urlscan.io, substitua essas opções por `--urlscan-only "$diretorio_privado"`.

```sh
python3 -B experiments/rc5-egress/provision_acceptance.py \
  --image linkguard-private:rc5 --nft-packages "$acervo"
python3 -B experiments/rc5-egress/verify_private.py \
  --image linkguard-private:rc5 --nft-packages "$acervo" --resolver "$dns_ipv4" \
  --redirect --reputation "$diretorio_privado"
```

## Uso diário

Cole o link e informe seu código de acesso quando solicitado. A instalação compartilhada exige o código com permissão externa para a ação online completa. O navegador limpa o código ao iniciar o pedido.

- **Verificar destino online** autoriza uma visita HTTPS com HEAD sem a parte após “?”, o acompanhamento de redirecionamentos e a consulta do site final nos históricos habilitados. O registro recebe o domínio registrável. O VirusTotal pode compartilhar a origem consultada. Falta de chave ou de histórico deve aparecer no resultado. Se o destino não for confirmado, não consultar automaticamente o endereço inicial em seu lugar.
- **Analisar sem visitar** envia o texto apenas ao seu LinkGuard. Use para links de confirmação, senhas, convites e acessos descartáveis. A instalação remota recebe o texto mesmo neste modo.
- **Personalizar análise** mantém as escolhas independentes, inclusive a possibilidade de visitar sem consultar terceiros. GET e envio de parâmetros exigem uma nova decisão explícita. Os dois botões simples ignoram as seleções avançadas.
- **Ver relatório técnico** mostra critérios e evidências na tela. Evite compartilhar a tela com sites privados visíveis. **Copiar resumo sem endereços** usa campos permitidos. Limpar a tela não apaga a área de transferência do aparelho.

## Aceite no iPhone

1. Registre revisão e ID da imagem reconstruída. Confirme em desktop a análise passiva, o gateway pronto, as duas permissões, a recuperação e o HTTPS. Use apenas uma instância. O endereço para o Safari precisa corresponder à origem configurada, com certificado confiável e túnel privado até a porta de loopback. Não desative validação TLS nem publique uma porta na rede.
2. Use um link de teste público autorizado, sem identificador pessoal, que responda a HEAD com um único 302 de um domínio A para um domínio B diferente e depois 200. Evite encurtadores com rastreamento ou destinos não autorizados. Use de preferência um destino com histórico conhecido.
3. No Safari, confirme que **Analisar sem visitar** não solicita visitas, históricos nem RDAP. Com um código limitado, a análise completa deve ser recusada. Reinsira o código autorizado. Toque uma vez em **Verificar destino online**.
4. Expanda o relatório. Confira dois saltos 302 e 200, site final B e, em cada histórico com resposta, o campo consulted_origin de B. Confira o domínio registrável de B no RDAP. O escopo solicitado sozinho não comprova que houve consulta. Se não houver relatório, registre a ausência. Se o provedor falhar, marque a integração como pendente. Nenhuma submissão nova. Pontuação neutra não aprova o link.
5. Confira alertas, texto sem rolagem horizontal, expansão e cópia sem endereços ou dados de autenticação. Limpe, recarregue e confirme que não ficou resultado nem código na tela. Registre data, versões do iOS e Safari, imagem, sequência HTTP, escopos, estados e falhas, sem segredos ou URLs pessoais. Encerre o ensaio e revise a retenção do túnel. Mudanças de rede requerem rever as proteções de saída.

## Capacidade e respostas parciais da R2

O backend limita a quatro as operações simultâneas por serviço e aguarda vaga dentro do prazo. A consulta de um histórico ou do registro pode exceder seu limite individual. Confira as fontes que efetivamente responderam mesmo quando o pedido geral retornar HTTP 200. Não conclua que o link é seguro com base no status HTTP.
