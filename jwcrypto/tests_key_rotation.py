# Copyright (C) 2015  JWCrypto Project Contributors - see LICENSE file

"""Integration tests for key rotation through JWK.generate_similar.

An authentication service rotates a signing or encryption key.  The
replacement key is created with
:meth:`jwcrypto.jwk.JWK.generate_similar` from the retired key.  The
rotation contract exercised here is:

* the replacement keeps the algorithm *scale* of the old key -- the
  RSA modulus size, the EC/OKP curve or the octet key length -- and
  the same declared usage constraints (``use`` / ``key_ops``);
* the replacement is a genuinely independent identity: a fresh RFC
  7638 thumbprint and independent private material, so tokens and
  ciphertext produced for the old key cannot be consumed by the new
  one;
* the preserved parameters are honoured by the operations actually
  allowed: JWS signature/MAC flows for ``sig`` keys and JWE key
  wrapping / key agreement flows for ``enc`` keys, while the opposite
  operations are refused;
* the old and new objects, together with the temporary key material
  written to disk, can be modified without affecting each other.

The tests correlate generation parameters, the public JWK identity
(thumbprint and public members) and the permitted JWS/JWE operations.
A different thumbprint is asserted only as an independence check; the
correctness of size and usage is established by the parameter-level and
operation-level assertions below, never by fingerprint inequality
alone.
"""

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from jwcrypto import jwe
from jwcrypto import jwk
from jwcrypto import jws
from jwcrypto.common import JWKeyNotFound
from jwcrypto.common import base64url_decode
from jwcrypto.common import base64url_encode
from jwcrypto.common import json_encode


ROTATION_PAYLOAD = b'jwcrypto key-rotation signature payload'
ROTATION_PLAINTEXT = b'jwcrypto key-rotation encrypted secret'

#: EC curve semantics: JWK crv name -> (pyca curve key size, encoded
#: width in bytes of x/y/d Base64urlUInt/Base64 values).
EC_CURVE_PARAMETERS = {
    'P-256': (256, 32),
    'P-384': (384, 48),
    'P-521': (521, 66),
    'secp256k1': (256, 32),
    'BP-256': (256, 32),
    'BP-384': (384, 48),
    'BP-512': (512, 64),
}

#: OKP curve semantics: crv -> (raw public bytes, raw private bytes,
#: pyca public class name, pyca private class name).
OKP_PARAMETERS = {
    'Ed25519': (32, 32, 'Ed25519PublicKey', 'Ed25519PrivateKey'),
    'Ed448': (57, 57, 'Ed448PublicKey', 'Ed448PrivateKey'),
    'X25519': (32, 32, 'X25519PublicKey', 'X25519PrivateKey'),
    'X448': (56, 56, 'X448PublicKey', 'X448PrivateKey'),
}


def rfc7638_thumbprint(key):
    """Compute the RFC 7638 thumbprint independently of JWK.thumbprint."""
    thumb_input = {'kty': key['kty']}
    for name, parameter in jwk.JWKValuesRegistry[key['kty']].items():
        if parameter.required:
            thumb_input[name] = key[name]
    if key['kty'] == 'AKP':  # RFC 9964 includes the algorithm member
        thumb_input['alg'] = key['alg']
    canonical = json.dumps(
        thumb_input, separators=(',', ':'), sort_keys=True)
    digest = hashlib.sha256(canonical.encode('utf-8')).digest()
    return base64url_encode(digest)


def compact_protected_header(token):
    """Return the decoded protected header of a compact JWS/JWE token."""
    first_segment = token.split('.', 1)[0]
    return json.loads(base64url_decode(first_segment).decode('utf-8'))


def sign_compact(key, alg, payload=ROTATION_PAYLOAD, kid=None,
                 allowed_algs=None):
    """Sign *payload* with *key* and return a compact JWS token."""
    signer = jws.JWS(payload)
    if allowed_algs is not None:
        signer.allowed_algs = list(allowed_algs)
    protected = {'alg': alg}
    if kid is not None:
        protected['kid'] = kid
    signer.add_signature(key, protected=protected)
    return signer.serialize(compact=True)


def verify_compact(token, key, allowed_algs=None):
    """Verify a compact JWS token with *key* and return its payload."""
    verifier = jws.JWS()
    if allowed_algs is not None:
        verifier.allowed_algs = list(allowed_algs)
    verifier.deserialize(token)
    verification_key = key if key.is_symmetric else key.public()
    verifier.verify(verification_key)
    return verifier.payload


def encrypt_compact(key, header, plaintext=ROTATION_PLAINTEXT):
    """Encrypt *plaintext* to *key* using the JOSE *header*."""
    envelope = jwe.JWE(plaintext, protected=json_encode(header))
    envelope.add_recipient(key)
    return envelope.serialize(compact=True)


def decrypt_compact(token, key):
    """Decrypt a compact JWE token with *key* and return plaintext."""
    envelope = jwe.JWE()
    envelope.deserialize(token, key)
    return envelope.payload


class TempKeyMaterialTestCase(unittest.TestCase):
    """Base class providing a private temporary key-material directory."""

    def setUp(self):
        super(TempKeyMaterialTestCase, self).setUp()
        self._tempdir = tempfile.TemporaryDirectory(
            prefix='jwcrypto-key-rotation-')
        self.addCleanup(self._tempdir.cleanup)
        self.material_dir = Path(self._tempdir.name)


# One entry per retired-key shape.  ``params`` are the generation
# parameters of the old key; the flow/header select the cryptographic
# operation that proves the preserved usage role.
ROTATION_CASES = [
    # Signature / MAC keys: the replacement keeps the ``sig`` role and
    # the exact algorithm scale (octet length, RSA bits, curve).
    {
        'id': 'oct256-sig-hs256',
        'family': 'oct',
        'params': {'kty': 'oct', 'size': 256, 'use': 'sig'},
        'size_bits': 256,
        'flow': 'jws',
        'jws_alg': 'HS256',
    },
    {
        'id': 'rsa2048-sig-rs256',
        'family': 'RSA',
        'params': {'kty': 'RSA', 'size': 2048, 'use': 'sig'},
        'size_bits': 2048,
        'flow': 'jws',
        'jws_alg': 'RS256',
    },
    {
        'id': 'rsa3072-sig-rs256',
        'family': 'RSA',
        'params': {'kty': 'RSA', 'size': 3072, 'use': 'sig'},
        'size_bits': 3072,
        'flow': 'jws',
        'jws_alg': 'RS256',
    },
    {
        'id': 'ec-p256-sig-es256',
        'family': 'EC',
        'params': {'kty': 'EC', 'crv': 'P-256', 'use': 'sig'},
        'flow': 'jws',
        'jws_alg': 'ES256',
    },
    {
        'id': 'ec-p384-sig-es384',
        'family': 'EC',
        'params': {'kty': 'EC', 'crv': 'P-384', 'use': 'sig'},
        'flow': 'jws',
        'jws_alg': 'ES384',
    },
    {
        'id': 'ec-p521-sig-es512',
        'family': 'EC',
        'params': {'kty': 'EC', 'crv': 'P-521', 'use': 'sig'},
        'flow': 'jws',
        'jws_alg': 'ES512',
    },
    {
        'id': 'ec-secp256k1-sig-es256k',
        'family': 'EC',
        'params': {'kty': 'EC', 'crv': 'secp256k1', 'use': 'sig'},
        'flow': 'jws',
        'jws_alg': 'ES256K',
    },
    {
        'id': 'ec-bp256-sig-bp256r1',
        'family': 'EC',
        'params': {'kty': 'EC', 'crv': 'BP-256', 'use': 'sig'},
        'flow': 'jws',
        'jws_alg': 'BP256R1',
        'allowed_algs': ['BP256R1'],
    },
    {
        'id': 'okp-ed25519-sig-eddsa',
        'family': 'OKP',
        'params': {'kty': 'OKP', 'crv': 'Ed25519', 'use': 'sig'},
        'flow': 'jws',
        'jws_alg': 'EdDSA',
    },
    {
        'id': 'okp-ed448-sig-eddsa',
        'family': 'OKP',
        'params': {'kty': 'OKP', 'crv': 'Ed448', 'use': 'sig'},
        'flow': 'jws',
        'jws_alg': 'EdDSA',
    },
    # Encryption / key-agreement keys: the replacement keeps the
    # ``enc`` role and the matching scale for the chosen JWE flow.
    {
        'id': 'oct128-enc-a128kw',
        'family': 'oct',
        'params': {'kty': 'oct', 'size': 128, 'use': 'enc'},
        'size_bits': 128,
        'flow': 'jwe',
        'header': {'alg': 'A128KW', 'enc': 'A128GCM'},
    },
    {
        'id': 'oct192-enc-a192kw',
        'family': 'oct',
        'params': {'kty': 'oct', 'size': 192, 'use': 'enc'},
        'size_bits': 192,
        'flow': 'jwe',
        'header': {'alg': 'A192KW', 'enc': 'A192GCM'},
    },
    {
        'id': 'oct256-enc-a256kw',
        'family': 'oct',
        'params': {'kty': 'oct', 'size': 256, 'use': 'enc'},
        'size_bits': 256,
        'flow': 'jwe',
        'header': {'alg': 'A256KW', 'enc': 'A256GCM'},
    },
    {
        'id': 'rsa2048-enc-rsa-oaep256',
        'family': 'RSA',
        'params': {'kty': 'RSA', 'size': 2048, 'use': 'enc'},
        'size_bits': 2048,
        'flow': 'jwe',
        'header': {'alg': 'RSA-OAEP-256', 'enc': 'A256GCM'},
    },
    {
        'id': 'ec-p256-enc-ecdh-es',
        'family': 'EC',
        'params': {'kty': 'EC', 'crv': 'P-256', 'use': 'enc'},
        'flow': 'jwe',
        'header': {'alg': 'ECDH-ES', 'enc': 'A128GCM'},
    },
    {
        'id': 'ec-p384-enc-ecdh-es-a192gcm',
        'family': 'EC',
        'params': {'kty': 'EC', 'crv': 'P-384', 'use': 'enc'},
        'flow': 'jwe',
        'header': {'alg': 'ECDH-ES', 'enc': 'A192GCM'},
    },
    {
        'id': 'ec-p521-enc-ecdh-es-a256gcm',
        'family': 'EC',
        'params': {'kty': 'EC', 'crv': 'P-521', 'use': 'enc'},
        'flow': 'jwe',
        'header': {'alg': 'ECDH-ES', 'enc': 'A256GCM'},
    },
    {
        'id': 'okp-x25519-enc-ecdh-es-a128kw',
        'family': 'OKP',
        'params': {'kty': 'OKP', 'crv': 'X25519', 'use': 'enc'},
        'flow': 'jwe',
        'header': {'alg': 'ECDH-ES+A128KW', 'enc': 'A128GCM'},
    },
    {
        'id': 'okp-x448-enc-ecdh-es-a256gcm',
        'family': 'OKP',
        'params': {'kty': 'OKP', 'crv': 'X448', 'use': 'enc'},
        'flow': 'jwe',
        'header': {'alg': 'ECDH-ES', 'enc': 'A256GCM'},
    },
]


class SimilarKeyRotationMatrixTests(TempKeyMaterialTestCase):
    """Parameter -> public identity -> allowed operation correlation."""

    def test_every_supported_family_rotates_to_a_similar_key(self):
        for case in ROTATION_CASES:
            with self.subTest(case=case['id']):
                self._check_rotation_case(case)

    def _check_rotation_case(self, case):
        # The retired key is built from the documented generation
        # parameters (the same inputs a rotation run would record).
        old = jwk.JWK.generate(**dict(case['params']))
        self._assert_family_scale(old, case)

        # The replacement is generated by the public similarity contract.
        new = jwk.JWK.generate_similar(old)
        self._assert_family_scale(new, case)

        # The scale-defining family parameters and the usage constraints
        # are carried over verbatim.
        for field in ('kty', 'crv', 'use', 'key_ops'):
            self.assertEqual(old.get(field), new.get(field), field)

        generate_params = new.get_generate_params()
        self.assertEqual(generate_params['kty'], old['kty'])
        if case['family'] in ('RSA', 'oct'):
            self.assertEqual(generate_params['size'], case['size_bits'])
        else:
            self.assertEqual(generate_params['crv'],
                             case['params']['crv'])
            self.assertNotIn('size', generate_params)

        # The new public identity satisfies the RFC 7638 generation
        # contract: an independently recomputed thumbprint matches and
        # the public JWK export round-trips to the same identity.
        self.assertEqual(old.thumbprint(), rfc7638_thumbprint(old))
        self.assertEqual(new.thumbprint(), rfc7638_thumbprint(new))
        self.assertNotEqual(old.thumbprint(), new.thumbprint())
        if not new.is_symmetric:
            public_jwk = new.export_public(as_dict=True)
            self.assertEqual(public_jwk['kty'], case['params']['kty'])
            if 'crv' in case['params']:
                self.assertEqual(public_jwk['crv'],
                                 case['params']['crv'])
            self.assertEqual(public_jwk['use'],
                             case['params'].get('use'))
            reimported_public = jwk.JWK.from_json(new.export_public())
            self.assertEqual(reimported_public.thumbprint(),
                             new.thumbprint())
        else:
            # Symmetric keys have no separate public JWK identity.
            with self.assertRaises(jwk.InvalidJWKType):
                new.export_public()

        # Independence of the secret material is a separate property;
        # it is not used as evidence that scale/usage were preserved.
        self._assert_independent_secret(old, new, case)

        # Persist temporary key material (JWK and, for asymmetric keys,
        # public JWK + PKCS#8 PEM) and reload the replacement from it.
        reloaded_new = self._write_and_reload_material(case, old, new)

        # The recorded parameters, the public identity and the actually
        # permitted cryptographic operations must all line up for the
        # old key, the in-memory replacement and the materialized copy.
        self._assert_operation_flow(old, case)
        self._assert_operation_flow(new, case)
        self._assert_operation_flow(reloaded_new, case)

        # The two identities are not interchangeable at the protocol
        # level: tokens bound to one key cannot be consumed by the other.
        self._assert_identity_isolation(case, old, new)

        # The replacement carries exactly the old usage authorization;
        # operations outside that role are refused.
        self._assert_usage_boundaries(new, case)

    def _assert_family_scale(self, key, case):
        """Lock the meaning of the scale parameter for one family."""
        family = case['family']
        use = case['params'].get('use')

        if family == 'oct':
            # size is expressed in bits; the stored k is size/8 bytes.
            self.assertEqual(len(base64url_decode(key['k'])) * 8,
                             case['size_bits'])
            self.assertEqual(key.get_generate_params()['size'],
                             case['size_bits'])
            return

        # Pick the public-key access operation allowed by the declared
        # usage so the constraint layer is exercised as well.
        operation = 'verify' if use == 'sig' else 'encrypt'
        public_key = key.get_op_key(operation)

        if family == 'RSA':
            # size is the RSA modulus strength in bits.
            self.assertEqual(public_key.key_size, case['size_bits'])
            self.assertEqual(len(base64url_decode(key['n'])),
                             case['size_bits'] // 8)
            exponent = int.from_bytes(base64url_decode(key['e']), 'big')
            self.assertEqual(exponent, 65537)
        elif family == 'EC':
            # crv selects the curve; coordinate widths follow the
            # curve field size (P-521 needs 66-byte coordinates).
            bits, width = EC_CURVE_PARAMETERS[key['crv']]
            self.assertEqual(key['crv'], case['params']['crv'])
            self.assertEqual(public_key.curve.key_size, bits)
            self.assertEqual(jwk.JWKpycaCurveMap[public_key.curve.name],
                             key['crv'])
            self.assertEqual(len(base64url_decode(key['x'])), width)
            self.assertEqual(len(base64url_decode(key['y'])), width)
            self.assertEqual(len(base64url_decode(key['d'])), width)
        else:  # OKP
            pub_len, priv_len, pub_type, priv_type = OKP_PARAMETERS[
                key['crv']]
            self.assertEqual(key['crv'], case['params']['crv'])
            self.assertEqual(len(base64url_decode(key['x'])), pub_len)
            self.assertEqual(len(base64url_decode(key['d'])), priv_len)
            self.assertEqual(type(public_key).__name__, pub_type)
            private_operation = 'sign' if use == 'sig' else 'decrypt'
            private_key = key.get_op_key(private_operation)
            self.assertEqual(type(private_key).__name__, priv_type)

    def _assert_independent_secret(self, old, new, case):
        family = case['family']
        if family == 'oct':
            self.assertNotEqual(old['k'], new['k'])
        elif family == 'RSA':
            self.assertNotEqual(old['n'], new['n'])
            self.assertNotEqual(old['d'], new['d'])
        else:
            self.assertNotEqual(old['x'], new['x'])
            self.assertNotEqual(old['d'], new['d'])
        self.assertNotEqual(old.thumbprint(), new.thumbprint())
        self.assertNotEqual(old.export(), new.export())
        self.assertNotEqual(old, new)

    def _write_and_reload_material(self, case, old, new):
        cid = case['id']
        directory = self.material_dir
        old_jwk_path = directory / '{}.old.jwk.json'.format(cid)
        new_jwk_path = directory / '{}.new.jwk.json'.format(cid)
        old_jwk_path.write_text(old.export())
        new_jwk_path.write_text(new.export())

        reloaded_new = jwk.JWK.from_json(new_jwk_path.read_text())
        self.assertEqual(reloaded_new.thumbprint(), new.thumbprint())

        if case['family'] != 'oct':
            new_public_path = directory / '{}.new.public.jwk.json'.format(
                cid)
            new_pem_path = directory / '{}.new.pem'.format(cid)
            new_public_path.write_text(new.export_public())
            new_pem_path.write_bytes(
                new.export_to_pem(private_key=True, password=None))
            reloaded_public = jwk.JWK.from_json(
                new_public_path.read_text())
            self.assertEqual(reloaded_public.thumbprint(),
                             new.thumbprint())
            pem_bytes = new_pem_path.read_bytes()
            self.assertTrue(pem_bytes.startswith(b'-----BEGIN '))
            # NOTE: JWK.from_pem routes through import_from_pyca, whose
            # OKP type table does not list X448 in this revision; the
            # JWK JSON material above is the canonical round-trip for
            # X448 and its ECDH flow is exercised separately.
            if case['params'].get('crv') != 'X448':
                reloaded_pem = jwk.JWK.from_pem(pem_bytes)
                self.assertEqual(reloaded_pem.thumbprint(),
                                 new.thumbprint())
        return reloaded_new

    def _assert_operation_flow(self, key, case):
        if case['flow'] == 'jws':
            token = sign_compact(
                key, case['jws_alg'],
                allowed_algs=case.get('allowed_algs'))
            header = compact_protected_header(token)
            self.assertEqual(header['alg'], case['jws_alg'])
            payload = verify_compact(
                token, key, allowed_algs=case.get('allowed_algs'))
            self.assertEqual(payload, ROTATION_PAYLOAD)
        else:
            token = encrypt_compact(key, case['header'])
            header = compact_protected_header(token)
            self.assertEqual(header['alg'], case['header']['alg'])
            self.assertEqual(header['enc'], case['header']['enc'])
            self.assertEqual(decrypt_compact(token, key),
                             ROTATION_PLAINTEXT)

    def _assert_identity_isolation(self, case, old, new):
        if case['flow'] == 'jws':
            old_token = sign_compact(
                old, case['jws_alg'],
                allowed_algs=case.get('allowed_algs'))
            new_token = sign_compact(
                new, case['jws_alg'],
                allowed_algs=case.get('allowed_algs'))
            with self.assertRaises(jws.InvalidJWSSignature):
                verify_compact(old_token, new,
                               allowed_algs=case.get('allowed_algs'))
            with self.assertRaises(jws.InvalidJWSSignature):
                verify_compact(new_token, old,
                               allowed_algs=case.get('allowed_algs'))
        else:
            old_token = encrypt_compact(old, case['header'])
            new_token = encrypt_compact(new, case['header'])
            with self.assertRaises(jwe.InvalidJWEData):
                decrypt_compact(old_token, new)
            with self.assertRaises(jwe.InvalidJWEData):
                decrypt_compact(new_token, old)

    def _assert_usage_boundaries(self, key, case):
        use = case['params'].get('use')
        if use == 'sig':
            # Signature keys may sign/verify but never encrypt/decrypt.
            self.assertIsNotNone(key.get_op_key('sign'))
            self.assertIsNotNone(key.get_op_key('verify'))
            for operation in ('encrypt', 'decrypt'):
                with self.assertRaises(jwk.InvalidJWKUsage):
                    key.get_op_key(operation)
        elif use == 'enc':
            # Encryption keys may encrypt/decrypt but never sign/verify.
            self.assertIsNotNone(key.get_op_key('encrypt'))
            self.assertIsNotNone(key.get_op_key('decrypt'))
            for operation in ('sign', 'verify'):
                with self.assertRaises(jwk.InvalidJWKUsage):
                    key.get_op_key(operation)


class FamilyParameterContractTests(unittest.TestCase):
    """Protect the meaning of every generation parameter per family."""

    def test_oct_size_parameter_means_key_length_in_bits(self):
        for bits in (128, 192, 256, 512):
            with self.subTest(bits=bits):
                key = jwk.JWK.generate(kty='oct', size=bits)
                self.assertEqual(len(base64url_decode(key['k'])) * 8,
                                 bits)
                self.assertEqual(key.get_generate_params()['size'], bits)
                similar = jwk.JWK.generate_similar(key)
                self.assertEqual(
                    len(base64url_decode(similar['k'])) * 8, bits)
                self.assertNotEqual(key['k'], similar['k'])

    def test_rsa_size_parameter_means_modulus_strength(self):
        for bits in (2048, 3072):
            with self.subTest(bits=bits):
                key = jwk.JWK.generate(kty='RSA', size=bits)
                public_key = key.get_op_key('verify')
                self.assertEqual(public_key.key_size, bits)
                self.assertEqual(len(base64url_decode(key['n'])),
                                 bits // 8)
                self.assertEqual(
                    int.from_bytes(base64url_decode(key['e']), 'big'),
                    65537)
                similar = jwk.JWK.generate_similar(key)
                self.assertEqual(
                    similar.get_op_key('verify').key_size, bits)
                self.assertNotEqual(key['n'], similar['n'])

    def test_rsa_public_exponent_is_a_generation_option(self):
        key = jwk.JWK.generate(kty='RSA', size=2048,
                               public_exponent=3)
        self.assertEqual(
            int.from_bytes(base64url_decode(key['e']), 'big'), 3)
        self.assertEqual(
            key.get_op_key('verify').public_numbers().e, 3)
        # Similarity preserves the scale (size); the exponent is not part
        # of the rotation contract and reverts to the library default.
        similar = jwk.JWK.generate_similar(key)
        self.assertEqual(
            similar.get_op_key('verify').public_numbers().e, 65537)
        params = similar.get_generate_params()
        self.assertEqual(params['size'], 2048)
        self.assertNotIn('public_exponent', params)

    def test_ec_curve_parameter_means_curve_and_coordinate_width(self):
        for crv, (bits, width) in EC_CURVE_PARAMETERS.items():
            with self.subTest(crv=crv):
                key = jwk.JWK.generate(kty='EC', crv=crv)
                public_key = key.get_op_key('verify')
                self.assertEqual(key['crv'], crv)
                self.assertEqual(public_key.curve.key_size, bits)
                self.assertEqual(
                    jwk.JWKpycaCurveMap[public_key.curve.name], crv)
                self.assertEqual(len(base64url_decode(key['x'])), width)
                self.assertEqual(len(base64url_decode(key['y'])), width)
                self.assertEqual(len(base64url_decode(key['d'])), width)
                similar = jwk.JWK.generate_similar(key)
                self.assertEqual(similar['crv'], crv)
                self.assertEqual(
                    similar.get_op_key('verify').curve.key_size, bits)
                self.assertNotEqual(key['d'], similar['d'])

    def test_okp_curve_parameter_means_family_and_raw_width(self):
        for crv, parameters in OKP_PARAMETERS.items():
            pub_len, priv_len, pub_type, priv_type = parameters
            with self.subTest(crv=crv):
                if crv not in jwk.ImplementedOkpCurves:
                    self.skipTest('OKP curve %s unavailable' % crv)
                key = jwk.JWK.generate(kty='OKP', crv=crv)
                self.assertEqual(len(base64url_decode(key['x'])),
                                 pub_len)
                self.assertEqual(len(base64url_decode(key['d'])),
                                 priv_len)
                self.assertEqual(
                    type(key.get_op_key('verify')).__name__, pub_type)
                private_operation = (
                    'sign' if crv in ('Ed25519', 'Ed448') else 'decrypt')
                self.assertEqual(
                    type(key.get_op_key(private_operation)).__name__,
                    priv_type)
                similar = jwk.JWK.generate_similar(key)
                self.assertEqual(similar['crv'], crv)
                self.assertEqual(
                    len(base64url_decode(similar['x'])), pub_len)
                self.assertNotEqual(key['d'], similar['d'])

    def test_unknown_family_parameters_are_rejected(self):
        with self.assertRaises(jwk.InvalidJWKType):
            jwk.JWK.generate(kty='not-a-key-type')
        with self.assertRaises(jwk.InvalidJWKValue):
            jwk.JWK.generate(kty='OKP')
        with self.assertRaises(jwk.InvalidJWKValue):
            jwk.JWK.generate(kty='EC', crv='P-999')


class KeyUsageRuleTests(unittest.TestCase):
    """key_ops / use rules must be preserved and enforced."""

    def test_key_ops_are_copied_verbatim_and_never_broadened(self):
        scenarios = [
            ('rsa-sign-verify',
             jwk.JWK.generate(kty='RSA', size=2048,
                              key_ops=['sign', 'verify']),
             ['sign', 'verify'], ['encrypt', 'decrypt']),
            ('rsa-wrap-unwrap',
             jwk.JWK.generate(kty='RSA', size=2048,
                              key_ops=['wrapKey', 'unwrapKey']),
             ['wrapKey', 'unwrapKey'], ['sign', 'verify']),
            ('oct-sign-only',
             jwk.JWK.generate(kty='oct', size=256, key_ops=['sign']),
             ['sign'], ['verify', 'encrypt']),
        ]
        for label, old, allowed, denied in scenarios:
            with self.subTest(scenario=label):
                new = jwk.JWK.generate_similar(old)
                self.assertEqual(old.get('key_ops'), allowed)
                self.assertEqual(new.get('key_ops'), allowed)
                for operation in allowed:
                    self.assertIsNotNone(new.get_op_key(operation))
                for operation in denied:
                    with self.assertRaises(jwk.InvalidJWKOperation):
                        new.get_op_key(operation)

    def test_preserved_key_ops_keep_real_protocol_roles(self):
        sig_ops = jwk.JWK.generate(
            kty='RSA', size=2048, key_ops=['sign', 'verify'])
        sig_similar = jwk.JWK.generate_similar(sig_ops)
        token = sign_compact(sig_similar, 'RS256')
        self.assertEqual(verify_compact(token, sig_similar),
                         ROTATION_PAYLOAD)

        # RSA key management (RSA-OAEP) requests wrapKey/unwrapKey.
        wrap_ops = jwk.JWK.generate(
            kty='RSA', size=2048, key_ops=['wrapKey', 'unwrapKey'])
        wrap_similar = jwk.JWK.generate_similar(wrap_ops)
        token = encrypt_compact(
            wrap_similar,
            {'alg': 'RSA-OAEP-256', 'enc': 'A256GCM'})
        self.assertEqual(decrypt_compact(token, wrap_similar),
                         ROTATION_PLAINTEXT)

        # Symmetric key wrapping (AES-KW) requests encrypt/decrypt.
        kw_ops = jwk.JWK.generate(
            kty='oct', size=256, key_ops=['encrypt', 'decrypt'])
        kw_similar = jwk.JWK.generate_similar(kw_ops)
        token = encrypt_compact(
            kw_similar, {'alg': 'A256KW', 'enc': 'A256GCM'})
        self.assertEqual(decrypt_compact(token, kw_similar),
                         ROTATION_PLAINTEXT)

        sign_only = jwk.JWK.generate(kty='oct', size=256,
                                     key_ops=['sign'])
        sign_only_similar = jwk.JWK.generate_similar(sign_only)
        token = sign_compact(sign_only_similar, 'HS256')
        self.assertEqual(token.count('.'), 2)
        with self.assertRaises(jwk.InvalidJWKOperation):
            sign_only_similar.get_op_key('verify')
        wrapping = jwe.JWE(
            ROTATION_PLAINTEXT,
            protected=json_encode({'alg': 'A256KW', 'enc': 'A256GCM'}))
        with self.assertRaises(jwk.InvalidJWKOperation):
            wrapping.add_recipient(sign_only_similar)

    def test_incompatible_use_and_key_ops_are_rejected(self):
        with self.assertRaises(jwk.InvalidJWKValue):
            jwk.JWK.generate(kty='oct', size=128, use='sig',
                             key_ops=['encrypt'])
        with self.assertRaises(jwk.InvalidJWKValue):
            jwk.JWK.generate(kty='RSA', size=2048, use='enc',
                             key_ops=['sign'])

        consistent = jwk.JWK.generate(
            kty='EC', crv='P-256', use='sig',
            key_ops=['sign', 'verify'])
        similar = jwk.JWK.generate_similar(consistent)
        self.assertEqual(similar['use'], 'sig')
        self.assertEqual(similar['key_ops'], ['sign', 'verify'])
        token = sign_compact(similar, 'ES256')
        self.assertEqual(verify_compact(token, similar),
                         ROTATION_PAYLOAD)
        with self.assertRaises(jwk.InvalidJWKUsage):
            similar.get_op_key('encrypt')

    def test_protocol_entry_points_enforce_declared_usage(self):
        sig_rsa = jwk.JWK.generate(kty='RSA', size=2048, use='sig')
        enc_rsa = jwk.JWK.generate(kty='RSA', size=2048, use='enc')

        envelope = jwe.JWE(
            ROTATION_PLAINTEXT,
            protected=json_encode(
                {'alg': 'RSA-OAEP-256', 'enc': 'A256GCM'}))
        with self.assertRaises(jwk.InvalidJWKUsage):
            envelope.add_recipient(sig_rsa)

        signature = jws.JWS(ROTATION_PAYLOAD)
        with self.assertRaises(jwk.InvalidJWKUsage):
            signature.add_signature(enc_rsa, protected={'alg': 'RS256'})

        sign_only = jwk.JWK.generate(
            kty='RSA', size=2048, key_ops=['sign'])
        envelope = jwe.JWE(
            ROTATION_PLAINTEXT,
            protected=json_encode(
                {'alg': 'RSA-OAEP-256', 'enc': 'A256GCM'}))
        with self.assertRaises(jwk.InvalidJWKOperation):
            envelope.add_recipient(sign_only)

        encrypt_only = jwk.JWK.generate(
            kty='RSA', size=2048, key_ops=['encrypt'])
        signature = jws.JWS(ROTATION_PAYLOAD)
        with self.assertRaises(jwk.InvalidJWKOperation):
            signature.add_signature(encrypt_only,
                                    protected={'alg': 'RS256'})


class RotationIdentityAndIsolationTests(TempKeyMaterialTestCase):
    """Old/new objects and their material stay independent after edits."""

    def test_mutating_old_object_does_not_affect_new_object(self):
        old = jwk.JWK.generate(
            kty='RSA', size=2048, use='sig', kid='auth-old')
        new = jwk.JWK.generate_similar(old)
        new['kid'] = 'auth-new'

        new_export_before = new.export()
        new_thumb_before = new.thumbprint()

        # Post-rotation edits to the retired object: identity metadata
        # and even the declared usage/operation constraints.
        old['kid'] = 'auth-old-mutated'
        old['use'] = 'enc'
        old['key_ops'] = ['encrypt', 'decrypt']
        old['rotation-note'] = 'post-rotation edit'

        # The replacement object keeps its exact exported identity and
        # its original authorization.
        self.assertEqual(new.export(), new_export_before)
        self.assertEqual(new.thumbprint(), new_thumb_before)
        self.assertEqual(new['kid'], 'auth-new')
        self.assertEqual(new['use'], 'sig')
        self.assertNotIn('key_ops', new)
        self.assertNotIn('rotation-note', new)

        # The edit really changed the old object's enforced behaviour:
        # its new 'enc' declaration blocks signing.
        with self.assertRaises(jwk.InvalidJWKUsage):
            old.get_op_key('sign')

        # The replacement still performs its original signature role.
        token = sign_compact(new, 'RS256')
        self.assertEqual(verify_compact(token, new), ROTATION_PAYLOAD)

    def test_temporary_material_files_are_isolated_after_edits(self):
        old = jwk.JWK.generate(kty='EC', crv='P-256', use='sig',
                               kid='ec-old')
        new = jwk.JWK.generate_similar(old)
        new['kid'] = 'ec-new'

        old_path = self.material_dir / 'ec-old.jwk.json'
        new_path = self.material_dir / 'ec-new.jwk.json'
        old_path.write_text(old.export())
        new_path.write_text(new.export())
        new_file_bytes_before = new_path.read_bytes()
        new_thumb = new.thumbprint()

        old_disk = jwk.JWK.from_json(old_path.read_text())
        new_disk = jwk.JWK.from_json(new_path.read_text())
        self.assertEqual(old_disk.thumbprint(), old.thumbprint())
        self.assertEqual(new_disk.thumbprint(), new_thumb)
        self.assertEqual(
            verify_compact(sign_compact(new_disk, 'ES256'), new_disk),
            ROTATION_PAYLOAD)

        # Simulate updating the retired key record in the key store.
        old_record = json.loads(old_path.read_text())
        old_record['kid'] = 'ec-old-edited'
        old_record['rotation-status'] = 'retired'
        old_path.write_text(json.dumps(old_record))

        # The replacement material file is untouched on disk and remains
        # a fully working key with the same public identity.
        self.assertEqual(new_path.read_bytes(), new_file_bytes_before)
        reloaded_new = jwk.JWK.from_json(new_path.read_text())
        self.assertEqual(reloaded_new.thumbprint(), new_thumb)
        self.assertEqual(reloaded_new['kid'], 'ec-new')
        self.assertEqual(
            verify_compact(sign_compact(reloaded_new, 'ES256'),
                           reloaded_new),
            ROTATION_PAYLOAD)

        # The edited old material reloads with the edit visible; the
        # thumbprint is stable because kid/metadata are not inputs.
        edited_old = jwk.JWK.from_json(old_path.read_text())
        self.assertEqual(edited_old['kid'], 'ec-old-edited')
        self.assertEqual(edited_old['rotation-status'], 'retired')
        self.assertEqual(edited_old.thumbprint(), old.thumbprint())

        # In-memory edits to one loaded object never write through to
        # the other object or to the material files.
        new_disk['kid'] = 'ec-new-memory-only'
        self.assertEqual(new_disk['kid'], 'ec-new-memory-only')
        self.assertEqual(old_disk['kid'], 'ec-old')
        self.assertEqual(
            jwk.JWK.from_json(new_path.read_text())['kid'], 'ec-new')

    def test_jwkset_rotation_workflow_with_temp_material_bundle(self):
        old = jwk.JWK.generate(kty='RSA', size=2048, use='sig')
        new = jwk.JWK.generate_similar(old)
        old['kid'] = 'auth-key-2024'
        new['kid'] = 'auth-key-2025'

        keyset = jwk.JWKSet()
        keyset.add(old)
        keyset.add(new)

        bundle_path = self.material_dir / 'auth-keyset.jwk.json'
        bundle_path.write_text(keyset.export())
        reloaded_set = jwk.JWKSet.from_json(bundle_path.read_text())
        self.assertEqual(len(reloaded_set['keys']), 2)

        rotated = reloaded_set.get_key('auth-key-2025')
        retired = reloaded_set.get_key('auth-key-2024')
        self.assertIsNotNone(rotated)
        self.assertIsNotNone(retired)
        self.assertEqual(rotated.thumbprint(), new.thumbprint())
        self.assertEqual(rotated.get('use'), 'sig')
        self.assertEqual(rotated.get_op_key('verify').key_size, 2048)

        # Kid-routed verification works through the serialized material
        # bundle for both the current and the previous key.
        new_token = sign_compact(new, 'RS256', kid='auth-key-2025')
        verifier = jws.JWS()
        verifier.deserialize(new_token)
        verifier.verify(reloaded_set)
        self.assertTrue(verifier.is_valid)
        self.assertEqual(verifier.payload, ROTATION_PAYLOAD)

        old_token = sign_compact(old, 'RS256', kid='auth-key-2024')
        verifier = jws.JWS()
        verifier.deserialize(old_token)
        verifier.verify(reloaded_set)
        self.assertTrue(verifier.is_valid)

        # Cut over: retire the old key from the live set.
        reloaded_set['keys'].remove(retired)
        self.assertIsNone(reloaded_set.get_key('auth-key-2024'))

        retired_verifier = jws.JWS()
        retired_verifier.deserialize(old_token)
        with self.assertRaises(JWKeyNotFound):
            retired_verifier.verify(reloaded_set)

        current_verifier = jws.JWS()
        current_verifier.deserialize(new_token)
        current_verifier.verify(reloaded_set)
        self.assertTrue(current_verifier.is_valid)


if __name__ == '__main__':
    unittest.main(verbosity=2)
