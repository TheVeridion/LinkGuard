# LinkGuard

O LinkGuard avalia URLs com foco em privacidade e processamento local. Combina heurísticas passivas com inspeção HTTPS opcional do destino, consultas históricas de reputação e cadastro RDAP. Não executa scripts de páginas nem garante que uma URL seja segura.

**v1.0.0 RC5 — candidata a lançamento.** O perfil padrão é offline. Para consultas online, use o [gateway autenticado privado](docs/gateway.pt-BR.md) em uma implantação IPv4 validada de instância única. O overlay online legado não é indicado para operação.

**Limites da candidata.** A [homologação](docs/validation.md) registra 15 CVEs Debian de gravidade alta sem correção indicada na varredura de 22/12/2026. Faltam o teste em iPhone físico e as consultas reais aos provedores nesta versão. Mantenha o serviço privado.

[English](README.md) · [Implantação](docs/deployment.pt-BR.md) · [Arquitetura e ameaças](docs/architecture.pt-BR.md) · [Privacidade](docs/privacy.pt-BR.md) · [Licenciamento](docs/licensing.pt-BR.md) · [Política de segurança](SECURITY.md) · [Homologação](docs/validation.md)

Mantido por TheVeridion sob a [licença MIT](LICENSE). Os dados de terceiros têm termos próprios.

## Executar o perfil local

Use Docker Engine ou Docker Desktop com Compose, Buildx e Linux/amd64. Use Docker Engine 28 ou mais recente para publicação no loopback. Neste diretório:

    docker compose --env-file .env.example build backend
    docker compose --env-file .env.example up -d --no-build --wait

Abra http://127.0.0.1:18787 no navegador. O perfil padrão oferece a análise passiva com o backend sem acesso de rede. A interface mantém a autorização explícita para inspeção e provedores. As operações de rede exigem uma implantação separada com egress seletivo validado.

Confira o estado com docker compose --env-file .env.example ps. Encerre e remova esta instalação com docker compose --env-file .env.example down --volumes. Reutilize o nome de projeto e os overlays, se definidos.

## Executar a imagem de testes

    docker build --platform linux/amd64 --target tests -t linkguard-tests:v1.0.0-rc5 .
    docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges --tmpfs /tmp:rw,nosuid,nodev,size=64m linkguard-tests:v1.0.0-rc5

O build usa a base oficial fixada por digest e os artefatos do PyPI com hashes verificados. O build confere as versões dos pacotes Debian na base. O runtime final exclui pytest, pip e ensurepip. Os locks se destinam ao CPython 3.13 em Debian 13 Linux/amd64.

Use a análise como apoio à revisão. Confirme solicitações sensíveis por um canal que você já conhece.

## Limites da candidata

O aplicativo usa o modo offline por padrão, inclusive quando LINKGUARD_OFFLINE está ausente. Para investigar links online, use o [gateway privado da RC5](docs/gateway.pt-BR.md) com HTTPS, autenticação, consentimento por operação e filtros de rede. O overlay legado continua bloqueado. A suíte Python usa fixtures; execute as regressões de navegador com `node --test tests/browser/*.cjs`. O ensaio separado verifica integrações reais. Submissões a provedores ficam desabilitadas até a verificação de autorização e privacidade.

A análise passiva distingue esquema HTTPS declarado de TLS verificado por inspeção HEAD autorizada. A cópia sanitizada inclui veredicto, cobertura e sinais agregados sem URLs, hostnames ou credenciais. Atualizar as dependências Python exige regeneração controlada dos locks. O Dependabot apenas propõe atualizações Docker.
