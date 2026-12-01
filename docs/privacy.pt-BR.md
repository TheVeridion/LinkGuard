# Privacidade e fluxo de dados

O navegador envia a URL e as opções explícitas para a própria origem HTTPS no modo compartilhado ou para o localhost no modo local. A borda descarta a query das rotas da sua API e encaminha só os cabeçalhos necessários. O backend examina a URL na memória, devolve apenas origens dos destinos e exibe a cobertura da análise. O bearer compartilhado é lido da requisição, sem cookies ou armazenamento do navegador.

A análise passiva não acessa o destino nem serviços de reputação. Com autorização e egress disponível em uma implantação futura, a inspeção usaria HEAD HTTPS com o caminho e sem a query. Isso pode divergir da navegação real, e o caminho pode conter dados sensíveis. A reputação de origem cobre esquema e host. Um parecer sobre a URL completa também exigiria caminho e query. Provedores receberiam a origem e aplicariam suas políticas próprias. Evite consultar ou submeter origens sensíveis.

Nos perfis Compose, o backend não tem egress. O Docker guarda eventos diagnósticos locais com limite de armazenamento. Logs de acesso estão desativados e os eventos omitem corpos, URLs, cabeçalhos sensíveis e credenciais. Um terminador TLS confiável pode acessar dados em claro e deve aplicar a mesma minimização. Veja [deployment](deployment.pt-BR.md).

## Visibilidade e cópia do relatório

O VirusTotal documenta que consultas e submissões da API podem adicionar observáveis ao conjunto de dados compartilhado. Ambas podem divulgar a origem. O aplicativo solicita visibilidade privada no urlscan.io e só confirma a submissão quando o retorno indica privado. O serviço ainda recebe a origem e pode retê-la conforme suas políticas. Somente uma análise datada e classificada como recente, dentro da janela de 30 dias, pode sustentar um resultado de reputação favorável. Evidências negativas antigas ou de data desconhecida ficam inconclusivas e continuam a exibir as contagens ou a pontuação disponíveis e a situação da data. Sinais de risco continuam visíveis independentemente da idade. Os contratos dos provedores foram testados com fixtures sintéticas, sem chamadas reais autenticadas.

O comando Copiar relatório sanitizado omite URLs, hostnames, dados da requisição e credenciais. Inclui cobertura, veredicto e sinais agregados.

[Política do conjunto de dados VirusTotal](https://docs.virustotal.com/reference/scan-url) · [Visibilidade no urlscan.io](https://docs.urlscan.io/pages/visibility)
