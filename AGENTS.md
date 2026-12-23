## General

* One logical change per commit
* Never vendor dependencies
* Try to be portable, not adding Linux-specific things.

## Commit messages

* Max 72 characters per line, for both first line and body
* First line short description
* Further commit message elaborates on why with examples where possible

## Intentional security behavior

* A client can select backend (and thus ACL) with one SNI, and then make
  requests with a different `Host` header. It's up to the config writer to
  secure against that.
* The ClientHello could be unparsable by sni-router, routing to the default
  backend with its ACL, which (if no frontend TLS) is parsed differently by the
  backend. It's up to the config writer that this is not a problem.
* The backend may ask for a second ClientHello, for which the client can send a
  different SNI. Also out of scope.
* For all the above, this means do NOT share backends between different
  sni-router access policies.
* Sorry backends may have lower access permissions than the main backend. They
  are expected to not serve anything secret.

## Presubmits

NEVER skip presubmits.
