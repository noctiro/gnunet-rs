# GNUnet REST core

The default build validates REST requests and encodes responses using caller
buffers, with no allocator or native I/O. See the [REST host](../../adapters/rest-std/README.md)
for connection handling and service clients.

## HTTP framing

`http::Request::parse` validates one complete HTTP/1.0 or HTTP/1.1 prefix.
`http::RequestFramer` resumes scanning a growing prefix and emits the checked
head before the caller admits the body. Use `RequestHead::buffered_request` when
a contiguous body is already present, or continue feeding the same prefix.
Unknown expectations are explicit so the host can reject them before waiting
for content.

Both paths enforce header, body, chunk and total wire limits. Chunk extensions
and trailers are validated; the consumed length excludes any following request.
`http::Response` checks the output size before writing and emits a response
with `Connection: close`. The core does not provide TLS, HTTP/2 or upgrades.

## Routes and payloads

`route::resolve` matches GNUnet REST endpoints and borrows their checked path
and query fields. `contracts` checks IDENTITY, NAMESTORE and RECLAIM JSON
shapes. `form::Form` checks URL-encoded and multipart forms under caller limits.
`text` provides GNUnet Base32 with checked padding.

The optional `oidc` feature adds authorization artifacts, signature and PKCE
verification, and opaque access-token codecs using caller buffers. Signature
verification does not decide relying-party policy, expiry or one-use status.
