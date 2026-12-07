# Copyright (C) 2024  JWCrypto Project Contributors - see LICENSE file

"""Leak-prevention tests for text representations and exception messages.

The operations platform writes JOSE objects and the exceptions raised while
processing them verbatim into audit logs that are readable by on-call staff
and by log-indexing systems.  The data-protection specification therefore
requires that:

* the plaintext carried by an *encrypted* token,
* private (asymmetric) key material, and
* symmetric key material

must never appear in the text representation (``str()``, ``repr()``,
``format()`` and any container that renders them) of any object, nor in the
message of any exception (including chained exceptions and tracebacks).

The content of a token that is only signed (JWS) is public by design, so it
may be displayed as usual.  Interfaces that export key material explicitly
(``JWK.export*()``, ``JWKSet.export()`` ...) are also outside the scope of
this restriction.

The library code is intentionally left untouched: wherever an implementation
does not (yet) meet the specification the corresponding test fails to document
the gap truthfully.
"""

import traceback
import unittest

from jwcrypto import jwe
from jwcrypto import jwk
from jwcrypto import jws
from jwcrypto import jwt
from jwcrypto.common import base64url_encode


# A value with the sensitivity of an identification number.
SECRET_PLAINTEXT = b'ID-NUMBER-19850731-0001-personal-data'
SECRET_TEXT = SECRET_PLAINTEXT.decode('utf-8')
SECRET_B64 = base64url_encode(SECRET_PLAINTEXT)


def private_markers(key):
    """Return the serialized private/symmetric parameters of a JWK.

    These are the values that must never show up in a text representation
    or an exception message.  Public parameters are deliberately excluded.
    """
    registry = jwk.JWKValuesRegistry[key['kty']]
    return [value for name, value in key.items()
            if name in registry and not registry[name].public]


def text_views(obj):
    """All the ways an object may end up as text in a log line."""
    return {
        'str': str(obj),
        'repr': repr(obj),
        'format': '{}'.format(obj),
        'container': '%r' % [obj],
    }


def exception_text(exc):
    """Render an exception the way an audit/logging pipeline would.

    Covers the exception message, its ``repr()``, the full formatted
    traceback and every exception in the ``__cause__``/``__context__``
    chain, because logging a traceback records the chained messages too.
    """
    chunks = [str(exc), repr(exc)]
    chunks.append(''.join(traceback.format_exception(
        type(exc), exc, exc.__traceback__)))
    seen = set()
    linked = exc.__cause__ or exc.__context__
    while linked is not None and id(linked) not in seen:
        seen.add(id(linked))
        chunks.append(str(linked))
        chunks.append(repr(linked))
        linked = linked.__cause__ or linked.__context__
    return '\n'.join(chunks)


class NoLeakAssertions:
    """Shared assertions implementing the data-protection specification.

    Mixed into ``unittest.TestCase`` subclasses, which provide the
    ``assert*`` helpers and ``subTest`` used below.
    """
    # pylint: disable=no-member

    def assertMarkersNonEmpty(self, markers):
        # Guard against tests that would vacuously pass because no
        # sensitive marker was actually collected.
        self.assertGreater(
            len(markers), 0,
            'test setup error: no sensitive markers were collected')

    def assertNoLeakInText(self, obj, markers):
        self.assertMarkersNonEmpty(markers)
        for view, text in text_views(obj).items():
            with self.subTest(view=view):
                leaked = [marker for marker in markers if marker in text]
                self.assertEqual(
                    leaked, [],
                    'sensitive material found in %s output: %r'
                    % (view, text))

    def assertNoLeakInException(self, exc, markers):
        self.assertMarkersNonEmpty(markers)
        text = exception_text(exc)
        leaked = [marker for marker in markers if marker in text]
        self.assertEqual(
            leaked, [],
            'sensitive material found in exception text: %r' % text)

    def assertPlaintextNotLeaked(self, text):
        self.assertNotIn(SECRET_TEXT, text)
        self.assertNotIn(SECRET_B64, text)

    def assertPlaintextLeakedNowhere(self, obj):
        for view, text in text_views(obj).items():
            with self.subTest(view=view):
                self.assertPlaintextNotLeaked(text)


class TestJWKLeakage(unittest.TestCase, NoLeakAssertions):
    """Keys: private and symmetric key material must not be renderable."""

    def setUp(self):
        self.keys = [
            jwk.JWK.generate(kty='oct', size=256, kid='symmetric'),
            jwk.JWK.generate(kty='RSA', size=2048, kid='rsa'),
            jwk.JWK.generate(kty='EC', crv='P-256', kid='ec'),
            jwk.JWK.generate(kty='OKP', crv='Ed25519', kid='okp-ed'),
            jwk.JWK.generate(kty='OKP', crv='X25519', kid='okp-x'),
        ]
        try:
            self.keys.append(
                jwk.JWK.generate(kty='AKP', alg='ML-DSA-44', kid='akp'))
        except Exception:  # pylint: disable=broad-except
            pass  # pragma: no cover - depends on cryptography version

    def test_private_material_absent_from_text_views(self):
        for key in self.keys:
            markers = private_markers(key)
            with self.subTest(kty=key['kty']):
                self.assertNoLeakInText(key, markers)

    def test_symmetric_key_value_absent_from_text_views(self):
        # The whole 'oct' key is secret material, spell it out explicitly.
        key = jwk.JWK.generate(kty='oct', size=256)
        self.assertNoLeakInText(key, [key['k']])

    def test_pem_private_key_absent_from_text_views(self):
        for key in self.keys:
            if not key.has_private:
                continue
            pem = key.export_to_pem(private_key=True, password=None)
            with self.subTest(kty=key['kty']):
                for text in text_views(key).values():
                    self.assertNotIn('PRIVATE KEY', text)
                    self.assertNotIn(pem.decode('utf-8'), text)

    def test_key_roundtrip_keeps_text_views_sanitized(self):
        for key in list(self.keys):
            if not key.has_private:
                continue
            with self.subTest(kty=key['kty']):
                reloaded = jwk.JWK.from_pem(
                    key.export_to_pem(private_key=True, password=None))
                self.assertNoLeakInText(reloaded, private_markers(reloaded))

    def test_key_import_exceptions_do_not_echo_key_material(self):
        symmetric = jwk.JWK.generate(kty='oct', size=256)
        cases = [
            lambda: jwk.JWK(kty='oct', k='not!valid!base64url!'),
            lambda: jwk.JWK.from_json(
                '{"kty":"oct","k":"%s-bogus"}' % symmetric['k']),
        ]
        for case in cases:
            with self.subTest(case=case):
                try:
                    case()
                except Exception as exc:  # pylint: disable=broad-except
                    self.assertNoLeakInException(exc, [symmetric['k']])
                else:  # pragma: no cover - construction must fail
                    self.fail('expected an exception')

    def test_explicit_export_interfaces_remain_available(self):
        # Explicitly exporting key material is an intentional operation,
        # it is not restricted by the specification.
        symmetric = jwk.JWK.generate(kty='oct', size=256)
        self.assertIn(symmetric['k'], symmetric.export())
        self.assertIn(symmetric['k'], symmetric.export_symmetric())

        rsa_key = jwk.JWK.generate(kty='RSA', size=2048)
        self.assertIn(rsa_key['d'], rsa_key.export_private())
        public = rsa_key.export_public(as_dict=True)
        self.assertNotIn('d', public)
        self.assertIn('n', public)


class TestJWKSetLeakage(unittest.TestCase, NoLeakAssertions):
    """Key sets must render only sanitized per-key representations."""

    def setUp(self):
        self.symmetric = jwk.JWK.generate(kty='oct', size=256, kid='s1')
        self.rsa_key = jwk.JWK.generate(kty='RSA', size=2048, kid='r1')
        self.ec_key = jwk.JWK.generate(kty='EC', crv='P-256', kid='e1')
        self.key_set = jwk.JWKSet()
        self.key_set.add(self.symmetric)
        self.key_set.add(self.rsa_key)
        self.key_set.add(self.ec_key)
        self.markers = private_markers(self.symmetric)
        self.markers += private_markers(self.rsa_key)
        self.markers += private_markers(self.ec_key)

    def test_key_material_absent_from_text_views(self):
        self.assertNoLeakInText(self.key_set, self.markers)

    def test_imported_key_set_text_views_are_sanitized(self):
        reloaded = jwk.JWKSet.from_json(self.key_set.export())
        markers = []
        for key in reloaded:
            markers.extend(private_markers(key))
        self.assertNoLeakInText(reloaded, markers)

    def test_explicit_export_remains_available(self):
        exported = self.key_set.export(private_keys=True)
        self.assertIn(self.rsa_key['d'], exported)
        self.assertIn(self.symmetric['k'], exported)


class TestJWSSignedTokenLeakage(unittest.TestCase, NoLeakAssertions):
    """Signed (JWS) tokens: content is public, key material is not."""

    def setUp(self):
        self.rsa_key = jwk.JWK.generate(kty='RSA', size=2048, kid='sig-rsa')
        self.other_rsa = jwk.JWK.generate(kty='RSA', size=2048, kid='sig-rsa2')
        self.symmetric = jwk.JWK.generate(kty='oct', size=256, kid='sig-hmac')
        self.other_symmetric = jwk.JWK.generate(kty='oct', size=256)
        self.ec_key = jwk.JWK.generate(kty='EC', crv='P-256', kid='sig-ec')

        self.signed = jws.JWS(SECRET_PLAINTEXT)
        self.signed.add_signature(
            self.rsa_key, alg='RS256', protected={'alg': 'RS256'})
        self.compact = self.signed.serialize(compact=True)

    def test_text_views_carry_public_payload_but_no_key_material(self):
        # The signed payload is public and must remain displayable.
        self.assertIn(SECRET_B64, str(self.signed))
        # ... while the private signing key must never be rendered.
        self.assertNoLeakInText(self.signed, private_markers(self.rsa_key))

    def test_hmac_text_views_hide_symmetric_key(self):
        token = jws.JWS(SECRET_PLAINTEXT)
        token.add_signature(
            self.symmetric, alg='HS256', protected={'alg': 'HS256'})
        self.assertIn(SECRET_B64, str(token))
        self.assertNoLeakInText(token, [self.symmetric['k']])

    def test_text_views_after_deserialization(self):
        token = jws.JWS.from_jose_token(self.compact)
        self.assertNoLeakInText(token, private_markers(self.rsa_key))

    def test_verification_failure_exception_hides_key_material(self):
        markers = private_markers(self.rsa_key)
        markers += private_markers(self.other_rsa)
        token = jws.JWS()
        with self.assertRaises(Exception) as caught:
            token.deserialize(self.compact, self.other_rsa)
        self.assertNoLeakInException(caught.exception, markers)
        # The internal verification log is rendered into the exception
        # message and may be inspected directly as well.
        log_text = repr(token.verifylog)
        for marker in markers:
            self.assertNotIn(marker, log_text)

    def test_hmac_verification_failure_hides_symmetric_key(self):
        token = jws.JWS(SECRET_PLAINTEXT)
        token.add_signature(
            self.symmetric, alg='HS256', protected={'alg': 'HS256'})
        compact = token.serialize(compact=True)

        failing = jws.JWS()
        with self.assertRaises(Exception) as caught:
            failing.deserialize(compact, self.other_symmetric)
        self.assertNoLeakInException(
            caught.exception,
            [self.symmetric['k'], self.other_symmetric['k']])

    def test_key_set_verification_failure_hides_all_key_material(self):
        key_set = jwk.JWKSet()
        key_set.add(self.other_rsa)
        markers = private_markers(self.rsa_key)
        markers += private_markers(self.other_rsa)
        token = jws.JWS()
        with self.assertRaises(Exception) as caught:
            token.deserialize(self.compact, key_set)
        self.assertNoLeakInException(caught.exception, markers)

    def test_malformed_token_exception_has_no_key_material(self):
        for raw in ('garbage', 'a.b', 'a.b.c.d'):
            with self.subTest(raw=raw):
                with self.assertRaises(Exception) as caught:
                    jws.JWS().deserialize(raw)
                self.assertNoLeakInException(
                    caught.exception, private_markers(self.rsa_key))

    def test_unsupported_algorithm_exception_hides_key_material(self):
        token = jws.JWS(SECRET_PLAINTEXT)
        with self.assertRaises(Exception) as caught:
            token.add_signature(
                self.rsa_key, alg='NOPE', protected={'alg': 'NOPE'})
        self.assertNoLeakInException(
            caught.exception, private_markers(self.rsa_key))


class TestJWEEncryptedTokenLeakage(unittest.TestCase, NoLeakAssertions):
    """Encrypted (JWE) tokens: plaintext and key material stay confidential."""

    def setUp(self):
        self.rsa_key = jwk.JWK.generate(kty='RSA', size=2048, kid='enc-rsa')
        self.other_rsa = jwk.JWK.generate(kty='RSA', size=2048)
        self.symmetric = jwk.JWK.generate(kty='oct', size=256, kid='enc-sym')
        self.other_symmetric = jwk.JWK.generate(kty='oct', size=256)
        self.ec_key = jwk.JWK.generate(kty='EC', crv='P-256')
        self.other_ec = jwk.JWK.generate(kty='EC', crv='P-256')
        self.password = jwk.JWK.from_password('correct horse battery staple')
        self.wrong_password = jwk.JWK.from_password('wrong password guess')

        self.encrypted = jwe.JWE(
            SECRET_PLAINTEXT,
            protected={'alg': 'RSA-OAEP', 'enc': 'A256GCM'},
            recipient=self.rsa_key)
        self.compact = self.encrypted.serialize(compact=True)

    def test_text_views_of_encrypted_token_hide_plaintext_and_key(self):
        markers = [SECRET_TEXT, SECRET_B64] + private_markers(self.rsa_key)
        self.assertNoLeakInText(self.encrypted, markers)

    def test_text_views_after_roundtrip_hide_plaintext_and_cek(self):
        token = jwe.JWE()
        token.deserialize(self.compact, self.rsa_key)
        markers = [SECRET_TEXT, SECRET_B64] + private_markers(self.rsa_key)
        self.assertNoLeakInText(token, markers)
        # The content-encryption key is symmetric key material too.
        self.assertNotIn(base64url_encode(token.cek), str(token))
        self.assertNotIn(base64url_encode(token.cek), repr(token))

    def test_all_key_management_algorithms_hide_plaintext(self):
        cases = [
            ({'alg': 'RSA-OAEP-256', 'enc': 'A256GCM'}, self.rsa_key),
            ({'alg': 'dir', 'enc': 'A256GCM'}, self.symmetric),
            ({'alg': 'A256KW', 'enc': 'A256GCM'}, self.symmetric),
            ({'alg': 'A256GCMKW', 'enc': 'A256GCM'}, self.symmetric),
            ({'alg': 'ECDH-ES+A128KW', 'enc': 'A128GCM'}, self.ec_key),
            ({'alg': 'PBES2-HS256+A128KW', 'enc': 'A128GCM'}, self.password),
        ]
        for header, key in cases:
            with self.subTest(alg=header['alg']):
                token = jwe.JWE(SECRET_PLAINTEXT, protected=header,
                                recipient=key)
                markers = [SECRET_TEXT, SECRET_B64] + private_markers(key)
                self.assertNoLeakInText(token, markers)

    def test_decryption_failure_exceptions_hide_plaintext_and_keys(self):
        cases = [
            ({'alg': 'RSA-OAEP', 'enc': 'A256GCM'}, self.rsa_key,
             self.other_rsa),
            ({'alg': 'dir', 'enc': 'A256GCM'}, self.symmetric,
             self.other_symmetric),
            ({'alg': 'A256KW', 'enc': 'A256GCM'}, self.symmetric,
             self.other_symmetric),
            ({'alg': 'A256GCMKW', 'enc': 'A256GCM'}, self.symmetric,
             self.other_symmetric),
            ({'alg': 'ECDH-ES+A128KW', 'enc': 'A128GCM'}, self.ec_key,
             self.other_ec),
        ]
        for header, signing_key, wrong_key in cases:
            with self.subTest(alg=header['alg']):
                compact = jwe.JWE(
                    SECRET_PLAINTEXT, protected=header,
                    recipient=signing_key).serialize(compact=True)
                token = jwe.JWE()
                with self.assertRaises(Exception) as caught:
                    token.deserialize(compact, wrong_key)
                markers = [SECRET_TEXT, SECRET_B64]
                markers += private_markers(signing_key)
                markers += private_markers(wrong_key)
                self.assertNoLeakInException(caught.exception, markers)

    def test_pbes2_wrong_password_exception_hides_password_and_plaintext(self):
        compact = jwe.JWE(
            SECRET_PLAINTEXT,
            protected={'alg': 'PBES2-HS256+A128KW', 'enc': 'A128GCM'},
            recipient=self.password).serialize(compact=True)
        token = jwe.JWE()
        with self.assertRaises(Exception) as caught:
            token.deserialize(compact, self.wrong_password)
        markers = [
            SECRET_TEXT, SECRET_B64,
            base64url_encode(b'correct horse battery staple'),
            base64url_encode(b'wrong password guess'),
        ]
        self.assertNoLeakInException(caught.exception, markers)

    def test_malformed_token_exception_hides_plaintext(self):
        with self.assertRaises(Exception) as caught:
            jwe.JWE().deserialize('this is not a jwe token')
        self.assertPlaintextNotLeaked(exception_text(caught.exception))

    def test_wrong_key_type_exception_hides_plaintext_and_key(self):
        with self.assertRaises(Exception) as caught:
            jwe.JWE(SECRET_PLAINTEXT,
                    protected={'alg': 'RSA-OAEP', 'enc': 'A256GCM'},
                    recipient=self.symmetric)
        markers = [SECRET_TEXT, SECRET_B64, self.symmetric['k']]
        self.assertNoLeakInException(caught.exception, markers)

    def test_plaintext_set_without_recipient_is_not_rendered(self):
        # A JWE holding plaintext before any recipient was added must not
        # render that plaintext in any text view.
        token = jwe.JWE(SECRET_PLAINTEXT)
        self.assertPlaintextLeakedNowhere(token)

    def test_fallback_representation_does_not_render_plaintext(self):
        # Force the fallback branch of __str__/__repr__ (serialize() fails
        # because the object is not a complete token yet).
        token = jwe.JWE(SECRET_PLAINTEXT)
        with self.assertRaises(Exception):
            token.serialize(compact=True)
        self.assertPlaintextLeakedNowhere(token)

    def test_decrypt_log_does_not_contain_plaintext_or_key_material(self):
        token = jwe.JWE()
        try:
            token.deserialize(
                jwe.JWE(SECRET_PLAINTEXT,
                        protected={'alg': 'dir', 'enc': 'A256GCM'},
                        recipient=self.symmetric).serialize(compact=True),
                self.other_symmetric)
        except Exception:  # pylint: disable=broad-except
            pass
        log_text = repr(token.decryptlog)
        self.assertPlaintextNotLeaked(log_text)
        self.assertNotIn(self.symmetric['k'], log_text)
        self.assertNotIn(self.other_symmetric['k'], log_text)


class TestJWTLeakage(unittest.TestCase, NoLeakAssertions):
    """High level JWT wrapper, with a focus on encrypted tokens."""

    def setUp(self):
        self.rsa_key = jwk.JWK.generate(kty='RSA', size=2048, kid='jwt-rsa')
        self.other_rsa = jwk.JWK.generate(kty='RSA', size=2048)
        self.symmetric = jwk.JWK.generate(kty='oct', size=256)

        self.encrypted = jwt.JWT(
            header={'alg': 'RSA-OAEP', 'enc': 'A256GCM'},
            claims={'id': SECRET_TEXT})
        self.encrypted.make_encrypted_token(self.rsa_key)
        self.encrypted_compact = self.encrypted.serialize()

        self.signed = jwt.JWT(header={'alg': 'RS256'},
                              claims={'id': 'public-claim-value'})
        self.signed.make_signed_token(self.rsa_key)
        self.signed_compact = self.signed.serialize()

    def test_encrypted_jwt_text_views_hide_claims(self):
        for view, text in text_views(self.encrypted).items():
            with self.subTest(view=view):
                self.assertPlaintextNotLeaked(text)

    def test_encrypted_jwt_repr_hides_claims_and_key_material(self):
        # The JWT repr embeds the raw claims and (via the nested JWE) may
        # reach JWE's fallback representation; neither may leak.
        text = repr(self.encrypted)
        self.assertPlaintextNotLeaked(text)
        for marker in private_markers(self.rsa_key):
            self.assertNotIn(marker, text)

    def test_encrypted_jwt_after_failed_validation_repr_is_sanitized(self):
        failing = jwt.JWT(header={'alg': 'RSA-OAEP', 'enc': 'A256GCM'},
                          claims={'id': SECRET_TEXT})
        with self.assertRaises(Exception):
            failing.deserialize(self.encrypted_compact, self.other_rsa)
        self.assertPlaintextLeakedNowhere(failing)

    def test_encrypted_jwt_claim_mismatch_exception_hides_claims(self):
        with self.assertRaises(Exception) as caught:
            jwt.JWT(jwt=self.encrypted_compact, key=self.rsa_key,
                    expected_type='JWE',
                    check_claims={'id': 'different-value'})
        self.assertPlaintextNotLeaked(exception_text(caught.exception))

    def test_encrypted_jwt_missing_claim_exception_hides_claims(self):
        with self.assertRaises(Exception) as caught:
            jwt.JWT(jwt=self.encrypted_compact, key=self.rsa_key,
                    expected_type='JWE',
                    check_claims={'sub': SECRET_TEXT})
        self.assertPlaintextNotLeaked(exception_text(caught.exception))

    def test_signed_jwt_may_display_public_claims(self):
        # Signed-only content is public: displaying it is expected and
        # must not be flagged.  The compact token carries the claims
        # base64url-encoded; the repr renders them verbatim.
        public_b64 = base64url_encode(b'{"id":"public-claim-value"}')
        self.assertIn(public_b64, str(self.signed))
        self.assertIn('public-claim-value', repr(self.signed))
        # Key material still must not appear.
        for marker in private_markers(self.rsa_key):
            self.assertNotIn(marker, repr(self.signed))

    def test_signed_jwt_claim_mismatch_exception_is_allowed(self):
        # The claim value is public, echoing it in an exception is fine.
        with self.assertRaises(Exception) as caught:
            jwt.JWT(jwt=self.signed_compact, key=self.rsa_key,
                    check_claims={'id': 'not-the-public-value'})
        self.assertIn('public-claim-value', str(caught.exception))
        for marker in private_markers(self.rsa_key):
            self.assertNotIn(marker, exception_text(caught.exception))

    def test_signed_hmac_jwt_hides_symmetric_key(self):
        token = jwt.JWT(header={'alg': 'HS256'},
                        claims={'id': 'public-claim-value'})
        token.make_signed_token(self.symmetric)
        for text in text_views(token).values():
            self.assertNotIn(self.symmetric['k'], text)

    def test_encrypted_jwt_wrong_key_exception_hides_everything(self):
        with self.assertRaises(Exception) as caught:
            jwt.JWT(jwt=self.encrypted_compact, key=self.other_rsa,
                    expected_type='JWE')
        markers = [SECRET_TEXT, SECRET_B64]
        markers += private_markers(self.rsa_key)
        markers += private_markers(self.other_rsa)
        self.assertNoLeakInException(caught.exception, markers)


if __name__ == '__main__':
    unittest.main()
