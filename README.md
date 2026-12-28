# GateKeeper

GateKeeper is a FastAPI gateway that protects a family of self-hosted web apps behind one signed access-code cookie. It decides whether a visitor may reach a host and path, then proxies or redirects the request.

Every `/api/*` route requires an API key: the standard base64 encoding of the UTF-8 `MANAGE_PASSWORD`, sent as `X-API-Key` (or `Authorization: Bearer` or the legacy `X-Internal-Api-Key`). The key is derived at call time and never stored, logged or returned as plaintext.

Documentation: https://novaprotocol.github.io/GateKeeper/

## License

All rights reserved. See [LICENSE](LICENSE).
