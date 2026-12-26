# Privacidade e fluxo de dados

O navegador envia a URL e as opções explícitas para a própria origem HTTPS no modo compartilhado ou para o localhost no modo local. A borda descarta a query das rotas da sua API e encaminha só os cabeçalhos necessários. O backend examina a URL na memória, devolve apenas origens dos destinos e exibe a cobertura da análise. O bearer compartilhado é lido da requisição, sem cookies ou armazenamento do navegador.

A análise passiva não acessa o destino nem serviços de reputação. No gateway privado, a inspeção autorizada usa por padrão HEAD HTTPS com o caminho e sem a query. Isso pode divergir da navegação real, e o caminho pode conter dados sensíveis. A reputação de origem cobre esquema e host. Um parecer sobre a URL completa também exigiria caminho e query. Provedores recebem a origem e aplicam suas políticas próprias. Evite consultar ou submeter origens sensíveis.

Nos perfis Compose, o backend não tem egress. O Docker guarda eventos diagnósticos locais com limite de armazenamento. Logs de acesso estão desativados e os eventos omitem corpos, URLs, cabeçalhos sensíveis e credenciais. Um terminador TLS confiável pode acessar dados em claro e deve aplicar a mesma minimização. Veja [deployment](deployment.pt-BR.md).

## Visibilidade e cópia do relatório

O [gateway privado](gateway.pt-BR.md) permite consultas autenticadas ao histórico. O perfil padrão permanece offline. Pedidos de submissão recebem bloqueio por política e `result_obtained=false`. Na suíte, consultas autorizadas enviam somente a origem escolhida a provedores simulados. O VirusTotal documenta que consultas da API podem incluir observáveis no conjunto de dados compartilhado. A visibilidade de um relatório existente do urlscan.io descreve o relatório retornado. Uma homologação futura de submissão requer garantias de visibilidade e retenção antes de divulgar dados. Respostas 429 aplicam cooldown por provedor e operação, com `Retry-After` em segundos ou data HTTP, limitado a 15–3600 segundos e padrão de 60 segundos se ausente ou inválido. Um relatório datado dentro da janela de 30 dias pode contribuir para o veredicto da origem consultada. Relatório ausente ou evidência antiga ou de data desconhecida deixam essa conclusão inconclusiva. Sinais de risco continuam visíveis independentemente da idade.

O botão **Copiar resumo sem endereços** omite URLs, hostnames, dados da requisição e credenciais. Inclui cobertura, veredicto e sinais agregados.

[Política do conjunto de dados VirusTotal](https://docs.virustotal.com/reference/scan-url) · [Visibilidade no urlscan.io](https://docs.urlscan.io/pages/visibility)

## Escopo da RC5 em desenvolvimento

A inspeção usa HEAD por padrão e GET apenas sob seleção e confirmação explícitas. A query vai somente para origens canônicas autorizadas. O aplicativo não copia a query da origem anterior para outra origem. A identificação de operações sensíveis é heurística. HEAD ou GET podem disparar uma ação de uso único no destino. Inspecione apenas links para os quais você tem autorização.

O usuário pode pedir o endereço observado na resposta e então revelá-lo como texto. O endereço representa o método HTTP e os parâmetros realmente enviados. Ele fica na memória da requisição, da resposta e do navegador e é excluído da cópia sanitizada, dos logs e de caches compartilhados. Um resultado parcial conserva as observações anteriores à falha e marca o terminal como desconhecido.

A reputação consulta a origem inicial ou final observada, conforme a seleção. O RDAP envia apenas o domínio registrável ao registro autoritativo. Seu cache volátil e limitado guarda a data cadastral mínima. Contatos, URLs completas e a resposta RDAP bruta são descartados. A idade do cadastro é evidência contextual.

## Ações rápidas da revisão privada

A visita online envia o caminho a cada site visitado, sem parâmetros de consulta. As pesquisas de reputação recebem a origem final confirmada e o RDAP recebe o domínio registrável. A opção sem visita envia o link ao próprio LinkGuard e não solicita operações externas. Nenhuma das duas reutiliza permissões da seção avançada. A cópia do resumo pode incluir a idade do domínio em dias. Verifique também retenção do túnel, Docker e navegador antes do uso compartilhado.
