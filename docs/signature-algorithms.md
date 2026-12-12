# Signature Algorithms: ML-DSA-65 and RS256

This document gives the reasons behind the algorithm requirements in [Signature Algorithms](https://openid.github.io/aauth-protocol/main.html#name-signature-algorithms) and the measurements they rest on. It accompanies [#23](https://github.com/openid/aauth-protocol/pull/23), which addresses [#5](https://github.com/openid/aauth-protocol/issues/5) and [#20](https://github.com/openid/aauth-protocol/issues/20).

## Decision

AAuth has two mandatory-to-implement (MTI) algorithms: `ML-DSA-65` ([RFC 9964](https://www.rfc-editor.org/rfc/rfc9964), [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)) and `RS256` ([RFC 7518, Section 3.3](https://www.rfc-editor.org/rfc/rfc7518#section-3.3)).

| Key | Algorithm | Lifetime |
|---|---|---|
| PS, AS and resource keys, published at a `jwks_uri` | `ML-DSA-65` only | months to years |
| AP key, published at a `jwks_uri` | `ML-DSA-65` (SHOULD), `RS256` (MAY) for an AP that cannot use `ML-DSA-65` | months to years |
| Agent key: the key bound in `cnf` of an agent's tokens | `RS256` (SHOULD), `ML-DSA-65` (MAY) | one agent token, at most 24 hours |

- Every verifier supports both algorithms for agent keys and AP keys.
- `RS256` is for agent keys and for APs that cannot use `ML-DSA-65`. A PS, AS or resource does not publish an `RS256` key at its `jwks_uri`, and a verifier rejects a non-`ML-DSA-65` key obtained from a PS, AS or resource `jwks_uri`.
- An agent generates a new signing key each time it refreshes its agent token.
- `RS256` keys have a modulus of at least 2048 bits.
- `Ed25519` (previously MUST) and `ES256` (previously SHOULD) are removed.

The split follows from one observation. A quantum adversary gains from breaking a signing key only while verifiers still accept it. Server keys stay valid for months or years, so they need a post-quantum algorithm now; the one exception is an AP that cannot use `ML-DSA-65`. Agent keys stay valid for one agent token's lifetime, and they travel on every request, so the algorithm for them is chosen on size.

## Server keys: ML-DSA-65

**A server key needs a post-quantum algorithm now.** A key at a `jwks_uri` is trusted for as long as it is published.

- An adversary who recovers an AP's key can mint agent tokens for every agent at that AP until the key is removed.
- An adversary who recovers a PS's or AS's key can mint person tokens or auth tokens.
- Replacing a server algorithm across a deployed ecosystem takes years. Server keys that start on `ML-DSA-65` never need that migration.

**Server key size costs little.** The server's public key stays off the wire: verifiers fetch it once from the `jwks_uri` and cache it. The server's signature does travel, inside the agent token, at 3,309 bytes.

**Why `ML-DSA-65` rather than `ML-DSA-44`.**

- **Hardware.** The macOS Secure Enclave holds only `ML-DSA-65` and `ML-DSA-87` keys. A deployment that keeps its AP key there produces `ML-DSA-65`, so verifiers would need `ML-DSA-65` whatever the specification required.
- **Security category.** FIPS 204 places `ML-DSA-65` in NIST security category 3 and `ML-DSA-44` in category 2. Lattice cryptanalysis is younger than RSA and elliptic-curve cryptanalysis, and an improved attack reaches category 2 first.
- **Guidance.** The UK NCSC recommends `ML-DSA-65`, and Germany's BSI lists `ML-DSA-65` and `ML-DSA-87` ([Fraunhofer AISEC comparison](https://www.aisec.fraunhofer.de/en/spotlights/Competence-Center-PQC/developments-in-pqc.html)). A deployment limited to `ML-DSA-44` is outside both lists.
- **Saving.** `ML-DSA-44` would save about 1.2 KB per agent token after base64url encoding. That saving does not outweigh the three points above.

**An AP that cannot use `ML-DSA-65` uses `RS256`.** A self-hosted AP may keep its key in a hardware security key, a TPM or a key management service that supports `RSA` but not yet `ML-DSA`, or run on a platform whose libraries lack `ML-DSA`. Requiring `ML-DSA-65` would exclude those APs.

- **Exposure.** An `RS256` AP key is long-lived and not quantum-resistant. An adversary who recovers it can mint agent tokens for that AP's agents until the AP replaces the key. For a self-hosted AP, those are one person's agents.
- **Containment.** PS, AS and resource keys stay `ML-DSA-65`. Their tokens vouch for people and grant authorization across every agent, so they carry the larger risk.
- **No new algorithm.** Every verifier already supports `RS256` for agent keys, so allowing it for AP keys adds nothing to implement.
- **Smaller requests.** An `RS256` AP signature is 256 bytes, against 3,309 for `ML-DSA-65` (table below).

## Agent keys: RS256

**An agent key is exposed for one agent token's lifetime.** The agent generates a new key with each agent token. A verifier accepts the key only while a token binding it is unexpired: at most 24 hours, and typically one hour. To forge a request, an adversary has to break the key inside that window. Signatures differ from ciphertext here: a signature recorded today and broken later gains the adversary nothing, because no verifier accepts the key by then.

**The agent key is chosen on size.** Every agent request carries three signature fields:

- `Signature-Key`, holding the agent token, which carries the AP's `ML-DSA-65` signature and the agent's public key in `cnf.jwk`
- `Signature`, holding the agent's signature over the request
- `Signature-Input`

The agent key appears twice: as the public key in the token, and as the request signature. The AP key appears once, as the token's signature. With an `ML-DSA-65` AP key:

| Agent key | `Signature-Key` | `Signature` | All three fields |
|---|--:|--:|--:|
| `ML-DSA-65` | 8,335 B | 4,429 B | 12,858 B |
| `ML-DSA-44` | 7,198 B | 3,245 B | 10,537 B |
| `RS256` (2048-bit) | 5,327 B | 361 B | 5,782 B |
| `ES256` | 4,998 B | 105 B | 5,197 B |
| `Ed25519` | 4,938 B | 105 B | 5,137 B |

With an `RS256` AP key:

| Agent key | `Signature-Key` | `Signature` | All three fields |
|---|--:|--:|--:|
| `ML-DSA-65` | 4,260 B | 4,429 B | 8,783 B |
| `RS256` (2048-bit) | 1,252 B | 361 B | 1,707 B |

Field sizes count the field name and value. The total adds `Signature-Input` and a CRLF per field.

Default request header limits on common platforms are below. "Per field" limits the largest single header line. "Total" limits all request headers together.

| Platform | Per field | Total | `ML-DSA-65` agent | `ML-DSA-44` agent | `RS256` agent |
|---|--:|--:|:-:|:-:|:-:|
| [nginx](https://nginx.org/en/docs/http/ngx_http_core_module.html) (`large_client_header_buffers`) | 8 KB | 32 KB | **over** | fits | fits |
| [Apache httpd 2.4](https://httpd.apache.org/docs/2.4/mod/core.html) (`LimitRequestFieldSize`) | 8,190 B | — | **over** | fits | fits |
| [Gunicorn](https://gunicorn.org/reference/settings/) (`limit_request_field_size`) | 8,190 B | — | **over** | fits | fits |
| [Heroku router](https://devcenter.heroku.com/articles/http-routing) | 8 KB | — | **over** | fits | fits |
| [Apache Tomcat 11](https://tomcat.apache.org/tomcat-11.0-doc/config/http.html) (`maxHttpRequestHeaderSize`) | — | 8 KB | **over** | **over** | fits |
| [Jetty 12](https://jetty.org/docs/jetty/12/operations-guide/modules/standard.html) (`requestHeaderSize`) | — | 8 KB | **over** | **over** | fits |
| [AWS API Gateway, HTTP API](https://docs.aws.amazon.com/apigateway/latest/developerguide/http-api-quotas.html) | — | 10 KB | **over** | **over** | fits |
| [HAProxy](https://docs.haproxy.org/3.2/configuration.html) (`tune.bufsize`) | — | 15 KB | fits | fits | fits |
| [Node.js](https://nodejs.org/api/cli.html) (`--max-http-header-size`) | — | 16 KB | fits | fits | fits |
| [IIS / HTTP.sys](https://learn.microsoft.com/en-us/troubleshoot/developer/webapps/iis/health-diagnostic-performance/httpsys-registry-windows) | 16 KB | 16 KB | fits | fits | fits |
| [AWS Application Load Balancer](https://docs.aws.amazon.com/elasticloadbalancing/latest/application/load-balancer-limits.html) | 16 KB | 64 KB | fits | fits | fits |
| [AWS API Gateway, REST](https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-execution-service-limits-table.html) | — | 20 KB | fits | fits | fits |
| [ASP.NET Core Kestrel](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.server.kestrel.core.kestrelserverlimits.maxrequestheaderstotalsize) | — | 32 KB | fits | fits | fits |
| [AWS CloudFront](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/cloudfront-limits.html) | — | 32 KB | fits | fits | fits |
| [Azure Application Gateway](https://learn.microsoft.com/en-us/azure/azure-resource-manager/management/azure-subscription-service-limits) | — | 32 KB | fits | fits | fits |
| [Vercel](https://vercel.com/docs/errors/REQUEST_HEADER_TOO_LARGE) | 32 KB | — | fits | fits | fits |
| [Envoy](https://www.envoyproxy.io/docs/envoy/latest/api-v3/extensions/filters/network/http_connection_manager/v3/http_connection_manager.proto) (`max_request_headers_kb`) | — | 60 KB | fits | fits | fits |
| [Google Cloud external ALB](https://docs.cloud.google.com/load-balancing/docs/quotas) | — | 60 KB | fits | fits | fits |
| [Azure Front Door](https://learn.microsoft.com/en-us/azure/azure-resource-manager/management/azure-subscription-service-limits) | — | 64 KB | fits | fits | fits |
| [Fastly](https://www.fastly.com/documentation/reference/vcl/constraints-and-limitations/) | — | 69 KB | fits | fits | fits |
| [Cloudflare](https://developers.cloudflare.com/fundamentals/reference/connection-limits/) | — | 128 KB | fits | fits | fits |
| [Go net/http](https://pkg.go.dev/net/http) (`MaxHeaderBytes`) | — | 1 MB | fits | fits | fits |

Some limits on these platforms are lower than the defaults above. Azure Application Gateway allows 8 KB per field over HTTP/2, and AWS API Gateway private REST APIs allow 8,000 bytes in total; an `ML-DSA-65` agent key exceeds both. The fit columns count only the three signature fields. Cookies, `Authorization` and every other header share the same budget, so an `ML-DSA-65` agent key leaves 3.5 KB of the Node.js 16 KB default for everything else.

An `ML-DSA-65` agent key would break agent requests at default settings on nginx, Apache httpd, Tomcat, Jetty and API Gateway HTTP APIs. The request fails before the application sees it, often with a bare 400 or 431, and the fix is a configuration change in infrastructure the resource developer may not control. An `RS256` agent key fits every default listed.

## Why RS256 for the classical algorithm

- **Availability.** OpenID Connect requires every OpenID Provider to support `RS256` ([OpenID Connect Core 1.0, Section 15.1](https://openid.net/specs/openid-connect-core-1_0.html#ServerMTI)). Every OpenID Connect and JOSE library supports it, and so does every cloud key management service and HSM an implementer is likely to use.
- **Verification cost.** A verifier checks an agent signature on every request. `RS256` verifies in 9 µs, against 31–32 µs for `Ed25519` and `ES256` and 67 µs for `ML-DSA-65`.
- **Cost of the choice.** `Ed25519` would save about 645 bytes per request (5,137 B against 5,782 B). `RSA` key generation takes about 20 ms, once per agent token. Neither cost matters at the scale of an agent request.

**Why not `ES256`.** `ES256` was RECOMMENDED for platforms whose hardware keystores lack `Ed25519`. Agent keys are now generated in software with each agent token, so hardware matters only for server keys. Those are `ML-DSA-65`, or `RS256` for an AP whose key storage lacks `ML-DSA`; hardware security keys, TPMs and key management services that lack `ML-DSA` support `RSA`.

**Why not `Ed25519`.** It was the MUST, and it is the smallest option. Keeping it would make three MTI algorithms instead of two. Its advantage over `RS256` is 645 bytes on a request that fits every listed limit either way.

## Moving agents to ML-DSA-65

Every verifier already supports `ML-DSA-65` for agent keys, so moving agents to it needs no change on the verifier side. An agent can use `ML-DSA-65` today wherever its request path accepts 13 KB of signature headers. Agents move to it by default when breaking an `RS256` key within an agent token's lifetime becomes feasible. Shortening the agent token's lifetime is the first response to a faster attack, because it shrinks the window without any change in size.

## Open questions for the WG

1. **SHOULD or MUST for `RS256` agent keys.** #23 writes SHOULD `RS256`, MAY `ML-DSA-65`, so an agent whose path accommodates the size can use `ML-DSA-65` now. A MUST would leave verifiers just as they are and remove that choice.
2. **`RS256` modulus.** #23 sets a minimum of 2048 bits. NIST IR 8547 (initial public draft) deprecates 112-bit security strength, which covers RSA-2048, after 2030. A 3072-bit key adds 128 bytes each to the key and the signature (about 400 bytes per request after encoding) and takes about 58 ms to generate.

## Measurements

| Algorithm | Public key | Signature | Key generation | Sign | Verify |
|---|--:|--:|--:|--:|--:|
| `Ed25519` | 32 B | 64 B | 14.5 µs | 14.2 µs | 31.9 µs |
| `ES256` | 64 B | 64 B | 9.5 µs | 11.8 µs | 31.3 µs |
| `RS256` (2048) | 259 B | 256 B | 20.2 ms | 292 µs | 9.2 µs |
| `RS256` (3072) | 387 B | 384 B | 58.2 ms | 848 µs | 17.5 µs |
| `ML-DSA-44` | 1,312 B | 2,420 B | 41.5 µs | 170 µs | 44.3 µs |
| `ML-DSA-65` | 1,952 B | 3,309 B | 77.2 µs | 300 µs | 67.3 µs |
| `ML-DSA-87` | 2,592 B | 4,627 B | 103 µs | 354 µs | 106 µs |

- **Setup.** Node.js 24.22.0 `node:crypto` with OpenSSL 3.5.8 on an Apple M5 Max, single thread. Times are medians over 2,000 sign and verify runs and 40–500 key generations.
- **Sizes.** Raw bytes, before base64url encoding. The `RSA` public key size counts `n` and `e`.
- **Headers.** Built from real keys and signatures. The agent token carries `iss`, `dwk`, `sub`, `ps`, `jti`, `iat`, `exp` and `cnf.jwk`.
- **Platform limits.** Defaults taken from each vendor's documentation, linked in the table above.
- **Portability.** Absolute times depend on the machine and the library. The ordering between algorithms carries over.

To reproduce, run [`signature-algorithms-bench.mjs`](signature-algorithms-bench.mjs) with Node.js 24 or later. It prints both measurement tables.
