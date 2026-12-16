# LinkGuard

O LinkGuard analisa o risco de URLs por heurísticas locais, com foco em privacidade. A **v1.0.0 RC4** é a referência de segurança, com implantação offline validada em laboratório. TheVeridion mantém o projeto sob a [licença MIT](LICENSE). A publicação pública exige aprovação específica.

[English](README.md) · [Deployment](docs/deployment.pt-BR.md) · [Arquitetura e ameaças](docs/architecture.pt-BR.md) · [Privacidade](docs/privacy.pt-BR.md) · [Licenciamento](docs/licensing.pt-BR.md) · [Política de segurança](SECURITY.md) · [Registro do projeto](docs/governance/PROJECT-RECORD.md) · [Validação](docs/governance/VALIDATION.md)

## Executar o perfil local

Use Docker Engine ou Docker Desktop com Compose, Buildx e Linux/amd64. Use Docker Engine 28 ou mais recente para publicação no loopback. Neste diretório:

    docker compose --env-file .env.example build backend
    docker compose --env-file .env.example up -d --no-build --wait

Abra http://127.0.0.1:18787 no navegador. O perfil padrão oferece a análise passiva com o backend sem acesso de rede. A interface mantém a autorização explícita para inspeção e provedores. As operações de rede exigem uma implantação separada com egress seletivo validado.

Confira o estado com docker compose --env-file .env.example ps. Encerre e remova esta instalação com docker compose --env-file .env.example down --volumes. Reutilize o nome de projeto e os overlays, se definidos.

## Executar a imagem de testes

    docker build --platform linux/amd64 --target tests -t linkguard-tests:v1.0.0 .
    docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges --tmpfs /tmp:rw,nosuid,nodev,size=64m linkguard-tests:v1.0.0

O build busca a base oficial fixada, o pacote de segurança Debian fixado por versão e SHA-256 e os artefatos do PyPI. O runtime final exclui pytest, pip e ensurepip. Os locks se destinam ao CPython 3.13 em Debian 13 Linux/amd64.

Use a análise como apoio à revisão. Confirme solicitações sensíveis por um canal que você já conhece.

## Limites da candidata

O aplicativo usa o modo offline por padrão, inclusive quando LINKGUARD_OFFLINE está ausente. Os perfis local e compartilhado distribuídos impõem esse modo. A interface desabilita operações de rede e a API também as mantém inativas quando solicitadas diretamente. Há código opt-in de inspeção e reputação para implantação futura com egress seletivo verificado. O laboratório Docker Desktop não validou esse perfil online.

A análise passiva distingue esquema HTTPS declarado de TLS verificado por inspeção HEAD autorizada. A cópia sanitizada inclui veredicto, cobertura e sinais agregados sem URLs, hostnames ou credenciais. Atualizar as dependências Python exige regeneração controlada dos locks. O Dependabot apenas propõe atualizações Docker.


## Correção de intenção do produto — 15/12/2026
O proprietário confirma que resolução segura online de destinos de links encurtados e consultas de reputação são requisitos essenciais. Heurísticas offline são complementares ou modo degradado. O padrão offline do RC4 é restrição temporária de segurança, não comportamento final pretendido. A função online permanece incompleta até homologação de segurança própria; este registro não habilita rede. Consulte o [registro do projeto](docs/governance/PROJECT-RECORD.md).
