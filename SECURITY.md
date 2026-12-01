# Security policy

## Report privately

During private candidate review, use a private channel agreed with TheVeridion. After public release, if private vulnerability reporting has been enabled, open the repository’s **Security and quality** tab and select **Report a vulnerability**. If the option is unavailable, ask the maintainer how to report privately. Include the version, deployment profile, observed behavior and impact. Use synthetic examples and omit confidential URLs, credentials, certificates and operational logs. Coordinate disclosure with the maintainer before sharing details publicly. [GitHub reporting instructions](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/report-privately)

## Deployment boundary

Use the documented launcher and preserve localhost publication, the protected socket, proxy validation, the request limits, and sanitized logging. The shared profile requires TLS at the configured edge or a trusted local terminator and separate bearer capabilities. The egress restrictions and remaining risks are in [the threat model](docs/architecture.md).

## Português

Durante a revisão privada, use um canal privado acordado com TheVeridion. Após a publicação, se o recurso de denúncia privada de vulnerabilidades estiver habilitado, abra a aba **Security and quality** do repositório e selecione **Report a vulnerability**. Se a opção estiver indisponível, peça ao responsável um canal privado. Informe versão, perfil afetado, comportamento e impacto. Use exemplos sintéticos e omita URLs confidenciais, credenciais, certificados e logs operacionais. Combine a divulgação com o responsável. Preserve os controles de implantação descritos em [arquitetura](docs/architecture.pt-BR.md). [Instruções do GitHub](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/report-privately)
