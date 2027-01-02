Test-only keys and certificates for `localhost`, generated with OpenSSL.
They protect nothing: never use them outside tests.

* `cert.pem`: a self-signed certificate for the key in `pkcs8.pem`.
* `ca.pem`: a test certificate authority. Its key was thrown away.
* `chain.pem`: a certificate for `localhost` and `127.0.0.1` with the
  key in `pkcs8.pem`, issued by `ca.pem`, followed by `ca.pem`. Clients
  that check certificates properly (rustls among them) refuse a
  self-signed certificate that is also a CA, so client tests serve this
  chain and trust `ca.pem`.
* `client.pem`: a client's certificate for `client.test`, with the key in
  `pkcs8.pem`, issued by `client-ca.pem`, followed by `client-ca.pem`. The
  authority's key was thrown away.
