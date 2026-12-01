# Contributing

Discuss focused changes with the maintainer. Include tests for behavior changes and run the full suite in the test image with networking disabled. Use temporary certificates, placeholder credentials and controlled mocks. Keep runtime changes separate from development tooling. Review changes to base digest, exact wheel hashes and third-party notices together. Keep logs, artifacts, generated keys and local environment files out of source control.

Changes to ingress, authorization, TLS, DNS, HTTP transport or logging need integration coverage for both local and shared profiles. Share the exposure, threat-model and privacy implications in the review. Coordinate contributions with TheVeridion while candidate review is private. The project uses the [MIT license](LICENSE). Follow the [security policy](SECURITY.md) when reporting a suspected vulnerability.

## Português

Combine mudanças pontuais com o responsável. Inclua testes e execute a suíte completa na imagem de testes sem rede. Use certificados efêmeros, credenciais fictícias e mocks. Separe runtime de ferramentas de desenvolvimento e revise juntos digest da base, hashes de wheels e avisos de terceiros. Mantenha logs, artefatos, chaves e arquivos de ambiente fora do código. Mudanças em TLS, rede, autenticação, DNS ou logs exigem evidência dos perfis local e compartilhado. Durante a revisão privada, combine contribuições com TheVeridion. O projeto usa a [licença MIT](LICENSE). Siga a [política de segurança](SECURITY.md) para relatar suspeitas de vulnerabilidade.
