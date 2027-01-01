# Cryptography and Export-Control Notice

Janus CryptoBOM includes cryptographic software and uses cryptographic libraries
from its dependencies (for example Go `crypto`/`crypto/tls`, `golang.org/x/crypto`,
`circl`, Rust `ring`/`rustls`/`fips204`, OpenSSL when configured, and optional
PKCS#11/HSM modules).

Export control, import and use regulations for cryptographic products differ by
country and jurisdiction. Operators are responsible for determining whether their
distribution, export, re-export, import or use of Janus CryptoBOM (including
bundled dependencies and configurations such as PKCS#11 modules, key sizes, or
post-quantum algorithms) requires licenses, notifications, classification or
end-user restrictions. This notice is not legal advice; consult qualified counsel
before distribution or commercial deployment.

Janus CryptoBOM is provided under the Apache License 2.0 without warranty; see
[`LICENSE`](../LICENSE) and [`NOTICE`](../NOTICE).