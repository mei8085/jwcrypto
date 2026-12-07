JSON Web Encryption (JWE)
=========================

The jwe Module implements the `JSON Web Encryption`_ standard.
A JSON Web Encryption is represented by a JWE object, related utility
classes and functions are available in this module too.

.. _JSON Web Encryption: https://tools.ietf.org/html/rfc7516

Classes
-------

.. autoclass:: jwcrypto.jwe.JWE
   :members:
   :show-inheritance:

Variables
---------

.. autodata:: jwcrypto.jwe.default_allowed_algs

.. autodata:: jwcrypto.jwe.default_max_recipients

.. autodata:: jwcrypto.jwe.default_max_compressed_size

.. autodata:: jwcrypto.jwe.default_max_plaintext_size

.. autodata:: jwcrypto.jwe.default_max_pbkdf2_iterations_budget

Exceptions
----------

.. autoclass:: jwcrypto.jwe.InvalidJWEOperation
   :members:
   :show-inheritance:

.. autoclass:: jwcrypto.jwe.InvalidJWEData
   :members:
   :show-inheritance:

.. autoclass:: jwcrypto.jwe.InvalidJWEDecryptionBudget
   :members:
   :show-inheritance:

.. autoclass:: jwcrypto.jwe.InvalidJWEKeyType
   :members:
   :show-inheritance:

.. autoclass:: jwcrypto.jwe.InvalidJWEKeyLength
   :members:
   :show-inheritance:

.. autoclass:: jwcrypto.jwe.InvalidCEKeyLength
   :members:
   :show-inheritance:

PBKDF2 work budget
~~~~~~~~~~~~~~~~~~

Tokens using the ``PBES2-HS*+A*KW`` algorithms force a PBKDF2 key
derivation whose cost is controlled by the recipient's ``p2c`` header
parameter.  A token with multiple recipients, or a ``JWKSet`` containing
several password-derived keys, can therefore trigger many expensive
derivations in a single ``decrypt()`` call even when none of the keys
matches.

Besides the per-derivation cap
:data:`jwcrypto.jwa.default_max_pbkdf2_iterations`, applications can set
a single aggregate budget covering *all* PBKDF2 derivations performed by
one decryption (across every recipient and every key in a key set).  The
setting is a module global, so it applies to every decryption entry
point (``JWE.decrypt``, ``JWE.deserialize(token, key=...)`` and
``JWT`` decryption)::

    from jwcrypto import jwe

    # At most 200000 PBKDF2 iterations total per decrypt() call.
    # None (the default) disables the aggregate budget.
    jwe.default_max_pbkdf2_iterations_budget = 200000

The budget is accumulated immediately before each derivation starts,
using that derivation's ``p2c`` count.  When the remaining budget is
smaller than the next derivation, that derivation is not started and
``InvalidJWEDecryptionBudget`` is raised, aborting the whole
decryption.  This error type is distinct from ``InvalidJWEData`` (key
mismatch) and ``JWKeyNotFound`` (no matching key in a ``JWKSet``), so
gateways can classify and log budget rejections separately.  A
per-call override is also available via
``JWE.decrypt(key, pbkdf2_budget=...)``.


Registries
----------

.. autodata:: jwcrypto.jwe.JWEHeaderRegistry
   :annotation:

Examples
--------

Symmetric keys
~~~~~~~~~~~~~~

Encrypt a JWE token::
    >>> from jwcrypto import jwk, jwe
    >>> from jwcrypto.common import json_encode
    >>> key = jwk.JWK.generate(kty='oct', size=256)
    >>> payload = "My Encrypted message"
    >>> jwetoken = jwe.JWE(payload.encode('utf-8'),
    ...                    json_encode({"alg": "A256KW",
    ...                                 "enc": "A256CBC-HS512"}))
    >>> jwetoken.add_recipient(key)
    >>> enc = jwetoken.serialize()

Decrypt a JWE token::
    >>> jwetoken = jwe.JWE()
    >>> jwetoken.deserialize(enc)
    >>> jwetoken.decrypt(key)
    >>> payload = jwetoken.payload

Asymmetric keys
~~~~~~~~~~~~~~~

Encrypt a JWE token::
    >>> from jwcrypto import jwk, jwe
    >>> from jwcrypto.common import json_encode, json_decode
    >>> public_key = jwk.JWK()
    >>> private_key = jwk.JWK.generate(kty='RSA', size=2048)
    >>> public_key.import_key(**json_decode(private_key.export_public()))
    >>> payload = "My Encrypted message"
    >>> protected_header = {
    ...     "alg": "RSA-OAEP-256",
    ...     "enc": "A256CBC-HS512",
    ...     "typ": "JWE",
    ...     "kid": public_key.thumbprint(),
    ... }
    >>> jwetoken = jwe.JWE(payload.encode('utf-8'),
    ...                    recipient=public_key,
    ...                    protected=protected_header)
    >>> enc = jwetoken.serialize()

Decrypt a JWE token::
    >>> jwetoken = jwe.JWE()
    >>> jwetoken.deserialize(enc, key=private_key)
    >>> payload = jwetoken.payload
