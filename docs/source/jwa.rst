JSON Web Algorithms (JWA)
=========================

The jwa Module implements the `JSON Web Algorithms`_ standard.
This module provides classes that implement all the cryptographic
algorithms required by the standard. All algorithms are accessible
through the `JWA` class.

.. _JSON Web Algorithms: http://tools.ietf.org/html/rfc7518

Classes
-------

.. autoclass:: jwcrypto.jwa.JWA
   :members:

.. autoclass:: jwcrypto.jwa.JWAAlgorithm
   :members: name, description, keysize, algorithm_usage_location,
             algorithm_use, status, deprecated_by,
             standard_reference, standard_status, standard_note,
             input_keysize
   :show-inheritance:

Registries
----------

.. autoattribute:: jwcrypto.jwa.JWA.algorithms_registry

Deprecation diagnostics
-----------------------

The registry records a lifecycle ``status`` for every algorithm name
(``active``, ``deprecated`` or ``prohibited``, matching the vocabulary
defined by :rfc:`9864` for the JOSE/IANA registrations).  The
diagnostics API turns that registration state into an actionable
deprecation summary that separates the *standard standing* of a name
(for example the polymorphic ``EdDSA`` name registered by :rfc:`8037`
versus the fully-specified ``Ed25519``/``Ed448`` names from
:rfc:`9864`), its *actual usage locations* (the ``alg``/``enc``
header location, the ``sig``/``kex``/``enc`` use and the library
default allowlists) and the state of the *runtime reminder switch*
:data:`default_warn_deprecated_algorithms`.

The diagnostics are read-only: they never instantiate algorithms,
never emit warnings and never change signing or verification
results.  In particular the legacy ``EdDSA`` name and the
curve-specific ``Ed25519``/``Ed448`` names remain fully usable for
legitimate signature verification.

.. autoclass:: jwcrypto.jwa.DeprecationReport
   :members:

.. autoclass:: jwcrypto.jwa.AlgorithmDiagnostic
   :members:

.. autofunction:: jwcrypto.jwa.deprecation_report
.. autofunction:: jwcrypto.jwa.deprecation_summary
.. autofunction:: jwcrypto.jwa.algorithm_diagnostic
.. autofunction:: jwcrypto.jwa.algorithm_diagnostics
.. autofunction:: jwcrypto.jwa.print_deprecation_summary

The summary can also be printed from the command line::

    python -m jwcrypto.jwa            # actionable text summary
    python -m jwcrypto.jwa --json    # structured JSON report
    python -m jwcrypto.jwa --all     # include active algorithms

Module Settings
---------------

.. autodata:: jwcrypto.jwa.default_max_pbkdf2_iterations
   :annotation:

.. autodata:: jwcrypto.jwa.default_enforce_hmac_key_length
   :annotation:

.. autodata:: jwcrypto.jwa.default_warn_deprecated_algorithms
   :annotation:
