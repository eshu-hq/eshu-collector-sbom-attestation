# runtime/transport

HTTP redirect safety policy for outbound collector requests:

- Refuses HTTPS-to-HTTP downgrades.
- Strips `Authorization` and `Cookie` headers across origins on redirects.
- Provides a strict no-redirect wrapper for credential-bearing requests.
