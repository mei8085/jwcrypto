# Copyright (C) 2016 JWCrypto Project Contributors - see LICENSE file

import json
import os
import re
import struct
import sys
import warnings
from abc import ABCMeta, abstractmethod
from binascii import hexlify, unhexlify

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import constant_time, hashes, hmac
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.asymmetric import utils as ec_utils
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.concatkdf import ConcatKDFHash
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.keywrap import aes_key_unwrap, aes_key_wrap
from cryptography.hazmat.primitives.padding import PKCS7

from jwcrypto.common import InvalidCEKeyLength
from jwcrypto.common import InvalidJWAAlgorithm
from jwcrypto.common import InvalidJWEData
from jwcrypto.common import InvalidJWEKeyLength
from jwcrypto.common import InvalidJWEKeyType
from jwcrypto.common import InvalidJWEOperation
from jwcrypto.common import base64url_decode, base64url_encode
from jwcrypto.common import json_decode
from jwcrypto.jwk import JWK


try:

    from cryptography.hazmat.primitives.asymmetric \
        import mldsa as _  # noqa: F401
    _MLDSA_AVAILABLE = True
except ImportError:
    _MLDSA_AVAILABLE = False


# Implements:
# - RFC 7518: JSON Web Algorithms (JWA)
# - RFC 8037: CFRG Elliptic Curve Diffie-Hellman (ECDH) and Signatures
#             in JSON Object Signing and Encryption (JOSE)
# - RFC 9864: Fully-Specified Algorithms for JSON Object Signing and
#             Encryption (JOSE) and CBOR Object Signing and Encryption
#             (COSE)

default_max_pbkdf2_iterations = 16384
"""The maximum number of iterations allowed for PBKDF2 key derivation.

This is a security measure to prevent denial-of-service attacks by malicious
actors providing a very high iteration count.
"""

default_warn_deprecated_algorithms = False
"""When True, emit a DeprecationWarning when instantiating an algorithm
whose status is 'deprecated'.

Disabled by default so that consumers are not disrupted by warnings for
algorithms that remain in wide use (e.g. EdDSA). Set to True to audit
your code for deprecated algorithm usage.

The current value of this runtime reminder switch is reported by the
registry diagnostics (see :func:`deprecation_report` and
:func:`deprecation_summary`); the diagnostics themselves never emit
warnings and never change verification behaviour.
"""

default_enforce_hmac_key_length = True
"""Enforces that the HMAC key length is at least the size of the hash
function's output, as recommended by RFC 7518.

This can be disabled for compatibility with legacy or non-compliant systems
that use shorter keys.
"""


class JWAAlgorithm(metaclass=ABCMeta):

    @property
    @abstractmethod
    def name(self):
        """The algorithm Name"""

    @property
    @abstractmethod
    def description(self):
        """A short description"""

    @property
    @abstractmethod
    def keysize(self):
        """The algorithm key size"""

    @property
    @abstractmethod
    def algorithm_usage_location(self):
        """One of 'alg', 'enc' or 'JWK'"""

    @property
    @abstractmethod
    def algorithm_use(self):
        """One of 'sig', 'kex', 'enc'"""

    status = 'active'
    """Algorithm status: 'active', 'deprecated', or 'prohibited'

    This is the registry lifecycle status, mirroring the
    'Deprecated'/'Prohibited' vocabulary defined by RFC 9864 for the
    JOSE/IANA algorithm registrations.  It is the primary input for
    the deprecation diagnostics.
    """

    deprecated_by = None
    """Replacement algorithm(s) for deprecated algorithms"""

    standard_reference = 'RFC 7518'
    """Standard document that defines or registers this algorithm name.

    This records the *standard standing* of the registered name
    (e.g. ``'RFC 8037'`` for the polymorphic ``EdDSA`` name and
    ``'RFC 9864'`` for the fully-specified ``Ed25519``/``Ed448``
    names).  It is ``None`` for library-specific names that have no
    standards registration.
    """

    standard_status = 'standard'
    """Standards standing of the name: ``'standard'`` for a name defined
    by a published specification and registered in the JOSE/IANA
    registry, or ``'custom'`` for a library-specific unregistered name.
    """

    standard_note = None
    """Optional free-form note about the standards status, for example
    the specification that deprecated a polymorphic registration."""

    @property
    def input_keysize(self):
        """The input key size"""
        try:
            return self.wrap_key_size
        except AttributeError:
            return self.keysize


def _bitsize(x):
    return len(x) * 8


def _inbytes(x):
    return x // 8


def _randombits(x):
    if x % 8 != 0:
        raise ValueError("length must be a multiple of 8")
    return os.urandom(_inbytes(x))


# Note: the number of bits should be a multiple of 16
def _encode_int(n, bits):
    e = '{:x}'.format(n)
    ilen = ((bits + 7) // 8) * 2  # number of bytes rounded up times 2 bytes
    return unhexlify(e.rjust(ilen, '0')[:ilen])


def _decode_int(n):
    return int(hexlify(n), 16)


class _RawJWS:

    def sign(self, key, payload):
        raise NotImplementedError

    def verify(self, key, payload, signature):
        raise NotImplementedError


class _RawHMAC(_RawJWS):

    keysize = None

    def __init__(self, hashfn):
        self.backend = default_backend()
        self.hashfn = hashfn

    def _hmac_setup(self, key, payload):
        # Ensure key size matches RFC 7518 requirements
        if default_enforce_hmac_key_length and _bitsize(key) < self.keysize:
            raise InvalidJWEKeyLength(self.keysize, _bitsize(key))
        h = hmac.HMAC(key, self.hashfn, backend=self.backend)
        h.update(payload)
        return h

    def sign(self, key, payload):
        skey = base64url_decode(key.get_op_key('sign'))
        h = self._hmac_setup(skey, payload)
        return h.finalize()

    def verify(self, key, payload, signature):
        vkey = base64url_decode(key.get_op_key('verify'))
        h = self._hmac_setup(vkey, payload)
        h.verify(signature)


class _RawRSA(_RawJWS):
    def __init__(self, padfn, hashfn):
        self.padfn = padfn
        self.hashfn = hashfn

    def sign(self, key, payload):
        skey = key.get_op_key('sign')
        return skey.sign(payload, self.padfn, self.hashfn)

    def verify(self, key, payload, signature):
        pkey = key.get_op_key('verify')
        pkey.verify(signature, payload, self.padfn, self.hashfn)


class _RawEC(_RawJWS):
    def __init__(self, curve, hashfn):
        self._curve = curve
        self.hashfn = hashfn

    @property
    def curve(self):
        return self._curve

    def sign(self, key, payload):
        skey = key.get_op_key('sign', self._curve)
        size = skey.key_size
        signature = skey.sign(payload, ec.ECDSA(self.hashfn))
        r, s = ec_utils.decode_dss_signature(signature)
        return _encode_int(r, size) + _encode_int(s, size)

    def verify(self, key, payload, signature):
        pkey = key.get_op_key('verify', self._curve)
        byte_length = (pkey.key_size + 7) // 8
        if len(signature) != byte_length * 2:
            raise InvalidSignature('Invalid signature length')
        r = signature[:byte_length]
        s = signature[byte_length:]
        enc_signature = ec_utils.encode_dss_signature(
            int(hexlify(r), 16), int(hexlify(s), 16))
        pkey.verify(enc_signature, payload, ec.ECDSA(self.hashfn))


class _RawNone(_RawJWS):

    def sign(self, key, payload):
        return ''

    def verify(self, key, payload, signature):
        if key['kty'] != 'oct' or key.get_op_key() != '':
            raise InvalidSignature('The "none" signature cannot be verified')


class _HS256(_RawHMAC, JWAAlgorithm):

    name = "HS256"
    description = "HMAC using SHA-256"
    keysize = 256
    algorithm_usage_location = 'alg'
    algorithm_use = 'sig'

    def __init__(self):
        super(_HS256, self).__init__(hashes.SHA256())


class _HS384(_RawHMAC, JWAAlgorithm):

    name = "HS384"
    description = "HMAC using SHA-384"
    keysize = 384
    algorithm_usage_location = 'alg'
    algorithm_use = 'sig'

    def __init__(self):
        super(_HS384, self).__init__(hashes.SHA384())


class _HS512(_RawHMAC, JWAAlgorithm):

    name = "HS512"
    description = "HMAC using SHA-512"
    keysize = 512
    algorithm_usage_location = 'alg'
    algorithm_use = 'sig'

    def __init__(self):
        super(_HS512, self).__init__(hashes.SHA512())


class _RS256(_RawRSA, JWAAlgorithm):

    name = "RS256"
    description = "RSASSA-PKCS1-v1_5 using SHA-256"
    keysize = 2048
    algorithm_usage_location = 'alg'
    algorithm_use = 'sig'

    def __init__(self):
        super(_RS256, self).__init__(padding.PKCS1v15(), hashes.SHA256())


class _RS384(_RawRSA, JWAAlgorithm):

    name = "RS384"
    description = "RSASSA-PKCS1-v1_5 using SHA-384"
    keysize = 2048
    algorithm_usage_location = 'alg'
    algorithm_use = 'sig'

    def __init__(self):
        super(_RS384, self).__init__(padding.PKCS1v15(), hashes.SHA384())


class _RS512(_RawRSA, JWAAlgorithm):

    name = "RS512"
    description = "RSASSA-PKCS1-v1_5 using SHA-512"
    keysize = 2048
    algorithm_usage_location = 'alg'
    algorithm_use = 'sig'

    def __init__(self):
        super(_RS512, self).__init__(padding.PKCS1v15(), hashes.SHA512())


class _ES256(_RawEC, JWAAlgorithm):

    name = "ES256"
    description = "ECDSA using P-256 and SHA-256"
    keysize = 256
    algorithm_usage_location = 'alg'
    algorithm_use = 'sig'

    def __init__(self):
        super(_ES256, self).__init__('P-256', hashes.SHA256())


class _ES256K(_RawEC, JWAAlgorithm):

    name = "ES256K"
    description = "ECDSA using secp256k1 curve and SHA-256"
    keysize = 256
    algorithm_usage_location = 'alg'
    algorithm_use = 'sig'
    standard_reference = 'RFC 8812'

    def __init__(self):
        super(_ES256K, self).__init__('secp256k1', hashes.SHA256())


class _ES384(_RawEC, JWAAlgorithm):

    name = "ES384"
    description = "ECDSA using P-384 and SHA-384"
    keysize = 384
    algorithm_usage_location = 'alg'
    algorithm_use = 'sig'

    def __init__(self):
        super(_ES384, self).__init__('P-384', hashes.SHA384())


class _ES512(_RawEC, JWAAlgorithm):

    name = "ES512"
    description = "ECDSA using P-521 and SHA-512"
    keysize = 512
    algorithm_usage_location = 'alg'
    algorithm_use = 'sig'

    def __init__(self):
        super(_ES512, self).__init__('P-521', hashes.SHA512())


class _PS256(_RawRSA, JWAAlgorithm):

    name = "PS256"
    description = "RSASSA-PSS using SHA-256 and MGF1 with SHA-256"
    keysize = 2048
    algorithm_usage_location = 'alg'
    algorithm_use = 'sig'

    def __init__(self):
        padfn = padding.PSS(padding.MGF1(hashes.SHA256()),
                            hashes.SHA256.digest_size)
        super(_PS256, self).__init__(padfn, hashes.SHA256())


class _PS384(_RawRSA, JWAAlgorithm):

    name = "PS384"
    description = "RSASSA-PSS using SHA-384 and MGF1 with SHA-384"
    keysize = 2048
    algorithm_usage_location = 'alg'
    algorithm_use = 'sig'

    def __init__(self):
        padfn = padding.PSS(padding.MGF1(hashes.SHA384()),
                            hashes.SHA384.digest_size)
        super(_PS384, self).__init__(padfn, hashes.SHA384())


class _PS512(_RawRSA, JWAAlgorithm):

    name = "PS512"
    description = "RSASSA-PSS using SHA-512 and MGF1 with SHA-512"
    keysize = 2048
    algorithm_usage_location = 'alg'
    algorithm_use = 'sig'

    def __init__(self):
        padfn = padding.PSS(padding.MGF1(hashes.SHA512()),
                            hashes.SHA512.digest_size)
        super(_PS512, self).__init__(padfn, hashes.SHA512())


class _None(_RawNone, JWAAlgorithm):

    name = "none"
    description = "No digital signature or MAC performed"
    keysize = 0
    algorithm_usage_location = 'alg'
    algorithm_use = 'sig'


class _RawKeyMgmt:

    def wrap(self, key, bitsize, cek, headers):
        raise NotImplementedError

    def unwrap(self, key, bitsize, ek, headers):
        raise NotImplementedError


class _RSA(_RawKeyMgmt):

    def __init__(self, padfn):
        self.padfn = padfn

    def _check_key(self, key):
        if not isinstance(key, JWK):
            raise ValueError('key is not a JWK object')
        if key['kty'] != 'RSA':
            raise InvalidJWEKeyType('RSA', key['kty'])

    # FIXME: get key size and ensure > 2048 bits
    def wrap(self, key, bitsize, cek, headers):
        self._check_key(key)
        if not cek:
            cek = _randombits(bitsize)
        rk = key.get_op_key('wrapKey')
        ek = rk.encrypt(cek, self.padfn)
        return {'cek': cek, 'ek': ek}

    def unwrap(self, key, bitsize, ek, headers):
        self._check_key(key)
        rk = key.get_op_key('unwrapKey')
        cek = rk.decrypt(ek, self.padfn)
        if _bitsize(cek) != bitsize:
            raise InvalidJWEKeyLength(bitsize, _bitsize(cek))
        return cek


class _Rsa15(_RSA, JWAAlgorithm):

    name = 'RSA1_5'
    description = "RSAES-PKCS1-v1_5"
    keysize = 2048
    algorithm_usage_location = 'alg'
    algorithm_use = 'kex'

    def __init__(self):
        super(_Rsa15, self).__init__(padding.PKCS1v15())

    def unwrap(self, key, bitsize, ek, headers):
        self._check_key(key)
        # Address MMA attack by implementing RFC 3218 - 2.3.2. Random Filling
        # provides a random cek that will cause the decryption engine to
        # run to the end, but will fail decryption later.

        # always generate a random cek so we spend roughly the
        # same time as in the exception side of the branch
        cek = _randombits(bitsize)
        try:
            cek = super(_Rsa15, self).unwrap(key, bitsize, ek, headers)
            # always raise so we always run through the exception handling
            # code in all cases
            raise ValueError('Dummy')
        except Exception:  # pylint: disable=broad-except
            return cek


class _RsaOaep(_RSA, JWAAlgorithm):

    name = 'RSA-OAEP'
    description = "RSAES OAEP using default parameters"
    keysize = 2048
    algorithm_usage_location = 'alg'
    algorithm_use = 'kex'

    def __init__(self):
        super(_RsaOaep, self).__init__(
            padding.OAEP(padding.MGF1(hashes.SHA1()),
                         hashes.SHA1(), None))


class _RsaOaep256(_RSA, JWAAlgorithm):  # noqa: ignore=N801

    name = 'RSA-OAEP-256'
    description = "RSAES OAEP using SHA-256 and MGF1 with SHA-256"
    keysize = 2048
    algorithm_usage_location = 'alg'
    algorithm_use = 'kex'

    def __init__(self):
        super(_RsaOaep256, self).__init__(
            padding.OAEP(padding.MGF1(hashes.SHA256()),
                         hashes.SHA256(), None))


class _AesKw(_RawKeyMgmt):

    keysize = None

    def __init__(self):
        self.backend = default_backend()

    def _get_key(self, key, op):
        if not isinstance(key, JWK):
            raise ValueError('key is not a JWK object')
        if key['kty'] != 'oct':
            raise InvalidJWEKeyType('oct', key['kty'])
        rk = base64url_decode(key.get_op_key(op))
        if _bitsize(rk) != self.keysize:
            raise InvalidJWEKeyLength(self.keysize, _bitsize(rk))
        return rk

    def wrap(self, key, bitsize, cek, headers):
        rk = self._get_key(key, 'encrypt')
        if not cek:
            cek = _randombits(bitsize)

        ek = aes_key_wrap(rk, cek, default_backend())

        return {'cek': cek, 'ek': ek}

    def unwrap(self, key, bitsize, ek, headers):
        rk = self._get_key(key, 'decrypt')

        cek = aes_key_unwrap(rk, ek, default_backend())
        if _bitsize(cek) != bitsize:
            raise InvalidJWEKeyLength(bitsize, _bitsize(cek))
        return cek


class _A128KW(_AesKw, JWAAlgorithm):

    name = 'A128KW'
    description = "AES Key Wrap using 128-bit key"
    keysize = 128
    algorithm_usage_location = 'alg'
    algorithm_use = 'kex'


class _A192KW(_AesKw, JWAAlgorithm):

    name = 'A192KW'
    description = "AES Key Wrap using 192-bit key"
    keysize = 192
    algorithm_usage_location = 'alg'
    algorithm_use = 'kex'


class _A256KW(_AesKw, JWAAlgorithm):

    name = 'A256KW'
    description = "AES Key Wrap using 256-bit key"
    keysize = 256
    algorithm_usage_location = 'alg'
    algorithm_use = 'kex'


class _AesGcmKw(_RawKeyMgmt):

    keysize = None

    def __init__(self):
        self.backend = default_backend()

    def _get_key(self, key, op):
        if not isinstance(key, JWK):
            raise ValueError('key is not a JWK object')
        if key['kty'] != 'oct':
            raise InvalidJWEKeyType('oct', key['kty'])
        rk = base64url_decode(key.get_op_key(op))
        if _bitsize(rk) != self.keysize:
            raise InvalidJWEKeyLength(self.keysize, _bitsize(rk))
        return rk

    def wrap(self, key, bitsize, cek, headers):
        rk = self._get_key(key, 'encrypt')
        if not cek:
            cek = _randombits(bitsize)

        iv = _randombits(96)
        cipher = Cipher(algorithms.AES(rk), modes.GCM(iv),
                        backend=self.backend)
        encryptor = cipher.encryptor()
        ek = encryptor.update(cek) + encryptor.finalize()

        tag = encryptor.tag
        return {'cek': cek, 'ek': ek,
                'header': {'iv': base64url_encode(iv),
                           'tag': base64url_encode(tag)}}

    def unwrap(self, key, bitsize, ek, headers):
        rk = self._get_key(key, 'decrypt')

        if 'iv' not in headers:
            raise ValueError('Invalid Header, missing "iv" parameter')
        iv = base64url_decode(headers['iv'])
        if 'tag' not in headers:
            raise ValueError('Invalid Header, missing "tag" parameter')
        tag = base64url_decode(headers['tag'])

        cipher = Cipher(algorithms.AES(rk), modes.GCM(iv, tag),
                        backend=self.backend)
        decryptor = cipher.decryptor()
        cek = decryptor.update(ek) + decryptor.finalize()
        if _bitsize(cek) != bitsize:
            raise InvalidJWEKeyLength(bitsize, _bitsize(cek))
        return cek


class _A128GcmKw(_AesGcmKw, JWAAlgorithm):

    name = 'A128GCMKW'
    description = "Key wrapping with AES GCM using 128-bit key"
    keysize = 128
    algorithm_usage_location = 'alg'
    algorithm_use = 'kex'


class _A192GcmKw(_AesGcmKw, JWAAlgorithm):

    name = 'A192GCMKW'
    description = "Key wrapping with AES GCM using 192-bit key"
    keysize = 192
    algorithm_usage_location = 'alg'
    algorithm_use = 'kex'


class _A256GcmKw(_AesGcmKw, JWAAlgorithm):

    name = 'A256GCMKW'
    description = "Key wrapping with AES GCM using 256-bit key"
    keysize = 256
    algorithm_usage_location = 'alg'
    algorithm_use = 'kex'


class _Pbes2HsAesKw(_RawKeyMgmt):

    name = None
    keysize = None
    hashsize = None

    def __init__(self):
        self.backend = default_backend()
        self.aeskwmap = {128: _A128KW, 192: _A192KW, 256: _A256KW}

    def _get_key(self, alg, key, p2s, p2c):
        if p2c > default_max_pbkdf2_iterations:
            raise ValueError('Invalid p2c value, too large')

        if not isinstance(key, JWK):
            # backwards compatibility for old interface
            if isinstance(key, bytes):
                plain = key
            else:
                plain = key.encode('utf8')
        else:
            plain = base64url_decode(key.get_op_key())

        salt = bytes(self.name.encode('utf8')) + b'\x00' + p2s

        if self.hashsize == 256:
            hashalg = hashes.SHA256()
        elif self.hashsize == 384:
            hashalg = hashes.SHA384()
        elif self.hashsize == 512:
            hashalg = hashes.SHA512()
        else:
            raise ValueError('Unknown Hash Size')

        kdf = PBKDF2HMAC(algorithm=hashalg, length=_inbytes(self.keysize),
                         salt=salt, iterations=p2c, backend=self.backend)
        rk = kdf.derive(plain)
        if _bitsize(rk) != self.keysize:
            raise InvalidJWEKeyLength(self.keysize, len(rk))
        return JWK(kty="oct", use="enc", k=base64url_encode(rk))

    def wrap(self, key, bitsize, cek, headers):
        ret_header = {}
        if 'p2s' in headers:
            p2s = base64url_decode(headers['p2s'])
            if len(p2s) < 8:
                raise ValueError('Invalid Salt, must be 8 or more octects')
        else:
            p2s = _randombits(128)
            ret_header['p2s'] = base64url_encode(p2s)
        if 'p2c' in headers:
            p2c = headers['p2c']
        else:
            p2c = 8192
            ret_header['p2c'] = p2c
        kek = self._get_key(headers['alg'], key, p2s, p2c)

        aeskw = self.aeskwmap[self.keysize]()
        ret = aeskw.wrap(kek, bitsize, cek, headers)
        if len(ret_header) > 0:
            ret['header'] = ret_header
        return ret

    def unwrap(self, key, bitsize, ek, headers):
        if 'p2s' not in headers:
            raise ValueError('Invalid Header, missing "p2s" parameter')
        if 'p2c' not in headers:
            raise ValueError('Invalid Header, missing "p2c" parameter')
        p2s = base64url_decode(headers['p2s'])
        p2c = headers['p2c']
        kek = self._get_key(headers['alg'], key, p2s, p2c)

        aeskw = self.aeskwmap[self.keysize]()
        return aeskw.unwrap(kek, bitsize, ek, headers)


class _Pbes2Hs256A128Kw(_Pbes2HsAesKw, JWAAlgorithm):

    name = 'PBES2-HS256+A128KW'
    description = 'PBES2 with HMAC SHA-256 and "A128KW" wrapping'
    keysize = 128
    algorithm_usage_location = 'alg'
    algorithm_use = 'kex'
    hashsize = 256


class _Pbes2Hs384A192Kw(_Pbes2HsAesKw, JWAAlgorithm):

    name = 'PBES2-HS384+A192KW'
    description = 'PBES2 with HMAC SHA-384 and "A192KW" wrapping'
    keysize = 192
    algorithm_usage_location = 'alg'
    algorithm_use = 'kex'
    hashsize = 384


class _Pbes2Hs512A256Kw(_Pbes2HsAesKw, JWAAlgorithm):

    name = 'PBES2-HS512+A256KW'
    description = 'PBES2 with HMAC SHA-512 and "A256KW" wrapping'
    keysize = 256
    algorithm_usage_location = 'alg'
    algorithm_use = 'kex'
    hashsize = 512


class _Direct(_RawKeyMgmt, JWAAlgorithm):

    name = 'dir'
    description = "Direct use of a shared symmetric key"
    keysize = 128
    algorithm_usage_location = 'alg'
    algorithm_use = 'kex'

    def _check_key(self, key):
        if not isinstance(key, JWK):
            raise ValueError('key is not a JWK object')
        if key['kty'] != 'oct':
            raise InvalidJWEKeyType('oct', key['kty'])

    def wrap(self, key, bitsize, cek, headers):
        self._check_key(key)
        if cek:
            return (cek, None)
        k = base64url_decode(key.get_op_key('encrypt'))
        if _bitsize(k) != bitsize:
            raise InvalidCEKeyLength(bitsize, _bitsize(k))
        return {'cek': k}

    def unwrap(self, key, bitsize, ek, headers):
        self._check_key(key)
        if ek != b'':
            raise ValueError('Invalid Encryption Key.')
        cek = base64url_decode(key.get_op_key('decrypt'))
        if _bitsize(cek) != bitsize:
            raise InvalidJWEKeyLength(bitsize, _bitsize(cek))
        return cek


class _EcdhEs(_RawKeyMgmt, JWAAlgorithm):

    name = 'ECDH-ES'
    description = "ECDH-ES using Concat KDF"
    algorithm_usage_location = 'alg'
    algorithm_use = 'kex'
    allow_ek = False
    keysize = None

    def __init__(self):
        self.backend = default_backend()
        self.aeskwmap = {128: _A128KW, 192: _A192KW, 256: _A256KW}

    def _check_key(self, key):
        if not isinstance(key, JWK):
            raise ValueError('key is not a JWK object')
        if key['kty'] not in ['EC', 'OKP']:
            raise InvalidJWEKeyType('EC or OKP', key['kty'])
        if key['kty'] == 'OKP':
            if key['crv'] not in ['X25519', 'X448']:
                raise InvalidJWEKeyType('X25519 or X448',
                                        key['crv'])

    def _derive(self, privkey, pubkey, alg, bitsize, headers):
        # OtherInfo is defined in NIST SP 56A 5.8.1.2.1

        # AlgorithmID
        otherinfo = struct.pack('>I', len(alg))
        otherinfo += bytes(alg.encode('utf8'))

        # PartyUInfo
        apu = base64url_decode(headers['apu']) if 'apu' in headers else b''
        otherinfo += struct.pack('>I', len(apu))
        otherinfo += apu

        # PartyVInfo
        apv = base64url_decode(headers['apv']) if 'apv' in headers else b''
        otherinfo += struct.pack('>I', len(apv))
        otherinfo += apv

        # SuppPubInfo
        otherinfo += struct.pack('>I', bitsize)

        # no SuppPrivInfo

        # Shared Key generation
        if isinstance(privkey, ec.EllipticCurvePrivateKey):
            shared_key = privkey.exchange(ec.ECDH(), pubkey)
        else:
            # X25519/X448
            shared_key = privkey.exchange(pubkey)

        ckdf = ConcatKDFHash(algorithm=hashes.SHA256(),
                             length=_inbytes(bitsize),
                             otherinfo=otherinfo,
                             backend=self.backend)
        return ckdf.derive(shared_key)

    def wrap(self, key, bitsize, cek, headers):
        self._check_key(key)
        dk_size = self.keysize
        if self.keysize is None:
            if cek is not None:
                raise InvalidJWEOperation('ECDH-ES cannot use an existing CEK')
            alg = headers['enc']
            dk_size = bitsize
        else:
            alg = headers['alg']

        epk = JWK.generate(kty=key['kty'], crv=key['crv'])
        dk = self._derive(epk.get_op_key('unwrapKey'),
                          key.get_op_key('wrapKey'),
                          alg, dk_size, headers)

        if self.keysize is None:
            ret = {'cek': dk}
        else:
            aeskw = self.aeskwmap[self.keysize]()
            kek = JWK(kty="oct", use="enc", k=base64url_encode(dk))
            ret = aeskw.wrap(kek, bitsize, cek, headers)

        ret['header'] = {'epk': json_decode(epk.export_public())}
        return ret

    def unwrap(self, key, bitsize, ek, headers):
        if 'epk' not in headers:
            raise ValueError('Invalid Header, missing "epk" parameter')
        if len(ek) > 0 and not self.allow_ek:
            raise InvalidJWEData('Non empty "ek" parameter')
        self._check_key(key)
        dk_size = self.keysize
        if self.keysize is None:
            alg = headers['enc']
            dk_size = bitsize
        else:
            alg = headers['alg']

        # 'epk' comes from the token sender: import it, never pass it to
        # JWK(), which honours the deprecated 'generate' parameter.
        epk = JWK()
        epk.import_key(**headers['epk'])
        dk = self._derive(key.get_op_key('unwrapKey'),
                          epk.get_op_key('wrapKey'),
                          alg, dk_size, headers)
        if self.keysize is None:
            return dk
        else:
            aeskw = self.aeskwmap[self.keysize]()
            kek = JWK(kty="oct", use="enc", k=base64url_encode(dk))
            cek = aeskw.unwrap(kek, bitsize, ek, headers)
            return cek


class _EcdhEsAes128Kw(_EcdhEs):

    name = 'ECDH-ES+A128KW'
    description = 'ECDH-ES using Concat KDF and "A128KW" wrapping'
    keysize = 128
    algorithm_usage_location = 'alg'
    algorithm_use = 'kex'
    allow_ek = True


class _EcdhEsAes192Kw(_EcdhEs):

    name = 'ECDH-ES+A192KW'
    description = 'ECDH-ES using Concat KDF and "A192KW" wrapping'
    keysize = 192
    algorithm_usage_location = 'alg'
    algorithm_use = 'kex'
    allow_ek = True


class _EcdhEsAes256Kw(_EcdhEs):

    name = 'ECDH-ES+A256KW'
    description = 'ECDH-ES using Concat KDF and "A256KW" wrapping'
    keysize = 256
    algorithm_usage_location = 'alg'
    algorithm_use = 'kex'
    allow_ek = True


class _EdDsa(_RawJWS, JWAAlgorithm):

    name = 'EdDSA'
    description = 'EdDSA using Ed25519 or Ed448 algorithms'
    algorithm_usage_location = 'alg'
    algorithm_use = 'sig'
    keysize = None
    status = 'deprecated'
    deprecated_by = 'Ed25519 or Ed448'
    standard_reference = 'RFC 8037'
    standard_status = 'standard'
    standard_note = (
        'Polymorphic registration: the curve is chosen via the JWK '
        '"crv" parameter (Ed25519 or Ed448). RFC 9864 marked the IANA '
        'JOSE "EdDSA" registration as Deprecated and provides the '
        'fully-specified "Ed25519" and "Ed448" names as replacements.')

    def sign(self, key, payload):
        if key['crv'] in ['Ed25519', 'Ed448']:
            skey = key.get_op_key('sign')
            return skey.sign(payload)
        raise NotImplementedError

    def verify(self, key, payload, signature):
        if key['crv'] in ['Ed25519', 'Ed448']:
            pkey = key.get_op_key('verify')
            return pkey.verify(signature, payload)
        raise NotImplementedError


class _Ed25519(_RawJWS, JWAAlgorithm):

    name = 'Ed25519'
    description = 'EdDSA using Ed25519'
    algorithm_usage_location = 'alg'
    algorithm_use = 'sig'
    keysize = None
    standard_reference = 'RFC 9864'
    standard_status = 'standard'
    standard_note = (
        'Fully-specified EdDSA identifier for the Ed25519 parameter set '
        '(RFC 8032 section 5.1); the algorithm name alone determines '
        'the curve.')

    def sign(self, key, payload):
        if key['crv'] != 'Ed25519':
            raise InvalidJWEKeyType('Ed25519', key['crv'])
        skey = key.get_op_key('sign')
        return skey.sign(payload)

    def verify(self, key, payload, signature):
        if key['crv'] != 'Ed25519':
            raise InvalidJWEKeyType('Ed25519', key['crv'])
        pkey = key.get_op_key('verify')
        return pkey.verify(signature, payload)


class _Ed448(_RawJWS, JWAAlgorithm):

    name = 'Ed448'
    description = 'EdDSA using Ed448'
    algorithm_usage_location = 'alg'
    algorithm_use = 'sig'
    keysize = None
    standard_reference = 'RFC 9864'
    standard_status = 'standard'
    standard_note = (
        'Fully-specified EdDSA identifier for the Ed448 parameter set '
        '(RFC 8032 section 5.2); the algorithm name alone determines '
        'the curve.')

    def sign(self, key, payload):
        if key['crv'] != 'Ed448':
            raise InvalidJWEKeyType('Ed448', key['crv'])
        skey = key.get_op_key('sign')
        return skey.sign(payload)

    def verify(self, key, payload, signature):
        if key['crv'] != 'Ed448':
            raise InvalidJWEKeyType('Ed448', key['crv'])
        pkey = key.get_op_key('verify')
        return pkey.verify(signature, payload)


class _RawMLDSA(_RawJWS):

    _alg_name = None

    def _check_key(self, key):
        if key['kty'] != 'AKP':
            raise InvalidJWEKeyType('AKP', key['kty'])
        if key.get('alg') != self._alg_name:
            raise InvalidJWEKeyType(self._alg_name, key.get('alg'))

    def sign(self, key, payload):
        if not _MLDSA_AVAILABLE:
            raise NotImplementedError(
                f'{self._alg_name} requires cryptography >= 49.0.0')
        self._check_key(key)
        skey = key.get_op_key('sign')
        return skey.sign(payload, context=b"")

    def verify(self, key, payload, signature):
        if not _MLDSA_AVAILABLE:
            raise NotImplementedError(
                f'{self._alg_name} requires cryptography >= 49.0.0')
        self._check_key(key)
        pkey = key.get_op_key('verify')
        pkey.verify(signature, payload, context=b"")


class _MLDSA44(_RawMLDSA, JWAAlgorithm):

    name = 'ML-DSA-44'
    description = 'ML-DSA using ML-DSA-44 parameter set'
    algorithm_usage_location = 'alg'
    algorithm_use = 'sig'
    keysize = None
    _alg_name = 'ML-DSA-44'
    standard_reference = 'RFC 9964'


class _MLDSA65(_RawMLDSA, JWAAlgorithm):

    name = 'ML-DSA-65'
    description = 'ML-DSA using ML-DSA-65 parameter set'
    algorithm_usage_location = 'alg'
    algorithm_use = 'sig'
    keysize = None
    _alg_name = 'ML-DSA-65'
    standard_reference = 'RFC 9964'


class _MLDSA87(_RawMLDSA, JWAAlgorithm):

    name = 'ML-DSA-87'
    description = 'ML-DSA using ML-DSA-87 parameter set'
    algorithm_usage_location = 'alg'
    algorithm_use = 'sig'
    keysize = None
    _alg_name = 'ML-DSA-87'
    standard_reference = 'RFC 9964'


class _RawJWE:

    def encrypt(self, k, aad, m):
        raise NotImplementedError

    def decrypt(self, k, aad, iv, e, t):
        raise NotImplementedError


class _AesCbcHmacSha2(_RawJWE):

    keysize = None

    def __init__(self, hashfn):
        self.backend = default_backend()
        self.hashfn = hashfn
        self.blocksize = algorithms.AES.block_size
        self.wrap_key_size = self.keysize * 2

    def _mac(self, k, aad, iv, e):
        al = _encode_int(_bitsize(aad), 64)
        h = hmac.HMAC(k, self.hashfn, backend=self.backend)
        h.update(aad)
        h.update(iv)
        h.update(e)
        h.update(al)
        m = h.finalize()
        return m[:_inbytes(self.keysize)]

    # RFC 7518 - 5.2.2
    def encrypt(self, k, aad, m):
        """ Encrypt according to the selected encryption and hashing
        functions.

        :param k: Encryption key
        :param aad: Additional Authentication Data
        :param m: Plaintext

        Returns a dictionary with the computed data.
        """
        if len(k) != _inbytes(self.wrap_key_size):
            raise ValueError("Invalid input key size")

        hkey = k[:_inbytes(self.keysize)]
        ekey = k[_inbytes(self.keysize):]

        # encrypt
        iv = _randombits(self.blocksize)
        cipher = Cipher(algorithms.AES(ekey), modes.CBC(iv),
                        backend=self.backend)
        encryptor = cipher.encryptor()
        padder = PKCS7(self.blocksize).padder()
        padded_data = padder.update(m) + padder.finalize()
        e = encryptor.update(padded_data) + encryptor.finalize()

        # mac
        t = self._mac(hkey, aad, iv, e)

        return (iv, e, t)

    def decrypt(self, k, aad, iv, e, t):
        """ Decrypt according to the selected encryption and hashing
        functions.
        :param k: Encryption key
        :param aad: Additional Authenticated Data
        :param iv: Initialization Vector
        :param e: Ciphertext
        :param t: Authentication Tag

        Returns plaintext or raises an error
        """
        if len(k) != _inbytes(self.wrap_key_size):
            raise ValueError("Invalid input key size")

        hkey = k[:_inbytes(self.keysize)]
        dkey = k[_inbytes(self.keysize):]

        # verify mac
        if not constant_time.bytes_eq(t, self._mac(hkey, aad, iv, e)):
            raise InvalidSignature('Failed to verify MAC')

        # decrypt
        cipher = Cipher(algorithms.AES(dkey), modes.CBC(iv),
                        backend=self.backend)
        decryptor = cipher.decryptor()
        d = decryptor.update(e) + decryptor.finalize()
        unpadder = PKCS7(self.blocksize).unpadder()
        return unpadder.update(d) + unpadder.finalize()


class _A128CbcHs256(_AesCbcHmacSha2, JWAAlgorithm):

    name = 'A128CBC-HS256'
    description = "AES_128_CBC_HMAC_SHA_256 authenticated"
    keysize = 128
    algorithm_usage_location = 'enc'
    algorithm_use = 'enc'

    def __init__(self):
        super(_A128CbcHs256, self).__init__(hashes.SHA256())


class _A192CbcHs384(_AesCbcHmacSha2, JWAAlgorithm):

    name = 'A192CBC-HS384'
    description = "AES_192_CBC_HMAC_SHA_384 authenticated"
    keysize = 192
    algorithm_usage_location = 'enc'
    algorithm_use = 'enc'

    def __init__(self):
        super(_A192CbcHs384, self).__init__(hashes.SHA384())


class _A256CbcHs512(_AesCbcHmacSha2, JWAAlgorithm):

    name = 'A256CBC-HS512'
    description = "AES_256_CBC_HMAC_SHA_512 authenticated"
    keysize = 256
    algorithm_usage_location = 'enc'
    algorithm_use = 'enc'

    def __init__(self):
        super(_A256CbcHs512, self).__init__(hashes.SHA512())


class _AesGcm(_RawJWE):

    keysize = None

    def __init__(self):
        self.backend = default_backend()
        self.wrap_key_size = self.keysize

    # RFC 7518 - 5.3
    def encrypt(self, k, aad, m):
        """ Encrypt according to the selected encryption and hashing
        functions.

        :param k: Encryption key
        :param aad: Additional Authentication Data
        :param m: Plaintext

        Returns a dictionary with the computed data.
        """
        iv = _randombits(96)
        cipher = Cipher(algorithms.AES(k), modes.GCM(iv),
                        backend=self.backend)
        encryptor = cipher.encryptor()
        encryptor.authenticate_additional_data(aad)
        e = encryptor.update(m) + encryptor.finalize()

        return (iv, e, encryptor.tag)

    def decrypt(self, k, aad, iv, e, t):
        """ Decrypt according to the selected encryption and hashing
        functions.
        :param k: Encryption key
        :param aad: Additional Authenticated Data
        :param iv: Initialization Vector
        :param e: Ciphertext
        :param t: Authentication Tag

        Returns plaintext or raises an error
        """
        cipher = Cipher(algorithms.AES(k), modes.GCM(iv, t),
                        backend=self.backend)
        decryptor = cipher.decryptor()
        decryptor.authenticate_additional_data(aad)
        return decryptor.update(e) + decryptor.finalize()


class _A128Gcm(_AesGcm, JWAAlgorithm):

    name = 'A128GCM'
    description = "AES GCM using 128-bit key"
    keysize = 128
    algorithm_usage_location = 'enc'
    algorithm_use = 'enc'


class _A192Gcm(_AesGcm, JWAAlgorithm):

    name = 'A192GCM'
    description = "AES GCM using 192-bit key"
    keysize = 192
    algorithm_usage_location = 'enc'
    algorithm_use = 'enc'


class _A256Gcm(_AesGcm, JWAAlgorithm):

    name = 'A256GCM'
    description = "AES GCM using 256-bit key"
    keysize = 256
    algorithm_usage_location = 'enc'
    algorithm_use = 'enc'


class _BP256R1(_RawEC, JWAAlgorithm):

    name = "BP256R1"
    description = (
        "ECDSA using Brainpool256R1 curve and SHA-256"
        " (unregistered, custom-defined in breach"
        " of IETF rules by gematik GmbH)"
    )
    keysize = 256
    algorithm_usage_location = 'alg'
    algorithm_use = 'sig'
    standard_reference = None
    standard_status = 'custom'

    def __init__(self):
        super(_BP256R1, self).__init__('BP-256', hashes.SHA256())


class _BP384R1(_RawEC, JWAAlgorithm):

    name = "BP384R1"
    description = (
        "ECDSA using Brainpool384R1 curve and SHA-384"
        " (unregistered, custom-defined in breach"
        " of IETF rules by gematik GmbH)"
    )
    keysize = 384
    algorithm_usage_location = 'alg'
    algorithm_use = 'sig'
    standard_reference = None
    standard_status = 'custom'

    def __init__(self):
        super(_BP384R1, self).__init__('BP-384', hashes.SHA384())


class _BP512R1(_RawEC, JWAAlgorithm):

    name = "BP512R1"
    description = (
        "ECDSA using Brainpool512R1 curve and SHA-512"
        " (unregistered, custom-defined in breach"
        " of IETF rules by gematik GmbH)"
    )
    keysize = 512
    algorithm_usage_location = 'alg'
    algorithm_use = 'sig'
    standard_reference = None
    standard_status = 'custom'

    def __init__(self):
        super(_BP512R1, self).__init__('BP-512', hashes.SHA512())


# ---------------------------------------------------------------------------
# Registry deprecation diagnostics
# ---------------------------------------------------------------------------
#
# The registry carries the lifecycle status of every algorithm name
# ('active', 'deprecated' or 'prohibited'; the same vocabulary used by
# RFC 9864 for the JOSE/IANA registrations).  The helpers in this
# section turn the registry metadata into an actionable, read-only
# deprecation summary that distinguishes:
#
# * the *standard standing* of a name (which specification registers
#   it, e.g. RFC 8037 for the polymorphic EdDSA name vs RFC 9864 for
#   the fully-specified Ed25519/Ed448 names);
# * the *actual usage locations* (the 'alg'/'enc' protocol location,
#   the 'sig'/'kex'/'enc' use and the library default allowlists);
# * the *runtime reminder switch* (``default_warn_deprecated_algorithms``
#   and the DeprecationWarning it enables).
#
# The diagnostics never instantiate algorithms, never emit warnings
# and never alter signing or verification behaviour.


def _registry_usage_wiring(name, alg_cls):
    """Return the concrete library locations wiring ``name``.

    The registry metadata declares the protocol location via
    ``algorithm_usage_location`` and ``algorithm_use``; the default
    allowlists of the JWS/JWE modules show where the name is actually
    accepted out of the box (JWT reuses the JWS allowlist).

    Imports are lazy to avoid an import cycle: ``jws``/``jwe`` import
    ``JWA`` from this module at module load time.
    """
    locations = [
        'JWA registry entry %r (usage location=%s, use=%s)' % (
            name, alg_cls.algorithm_usage_location,
            alg_cls.algorithm_use),
    ]
    try:
        from jwcrypto.jws import default_allowed_algs as jws_algs
    except ImportError:  # pragma: no cover - jws is always available
        jws_algs = ()
    if name in jws_algs:
        locations.append(
            'jws.default_allowed_algs: accepted by default by JWS '
            'signing/verification and by JWT (which reuses this list)')
    try:
        from jwcrypto.jwe import default_allowed_algs as jwe_algs
    except ImportError:  # pragma: no cover - jwe is always available
        jwe_algs = ()
    if name in jwe_algs:
        locations.append(
            'jwe.default_allowed_algs: accepted by default by JWE '
            'encryption/key-management operations')
    return tuple(locations)


def _parse_replacements(deprecated_by, registry):
    """Extract registered replacement names from a ``deprecated_by`` note.

    The note is free-form text (e.g. ``'Ed25519 or Ed448'``); only
    whitespace/punctuation-delimited tokens that exactly match a
    registered algorithm name are returned, preserving order.
    """
    if not deprecated_by:
        return ()
    tokens = re.findall(r'[A-Za-z0-9][A-Za-z0-9_+#.\-]*', deprecated_by)
    replacements = []
    for token in tokens:
        if token in registry and token not in replacements:
            replacements.append(token)
    return tuple(replacements)


class AlgorithmDiagnostic:
    """Diagnostic information for a single registered algorithm name.

    Produced by :meth:`JWA.algorithm_diagnostic` and collected by
    :class:`DeprecationReport`.  Every fact is derived from the
    registered algorithm class and the current runtime switch; the
    object is a read-only snapshot.

    Attribute access is supported (``diag.status``) as well as
    mapping-style access (``diag['status']``) and
    :meth:`to_dict` for JSON serialization.
    """

    def __init__(self, name, alg_cls, *, warning_enabled,
                 used_in=None, replacements=None):
        self.name = name
        self.alg_class = alg_cls
        self.status = alg_cls.status
        self.is_active = self.status == 'active'
        self.is_deprecated = self.status == 'deprecated'
        self.is_prohibited = self.status == 'prohibited'
        self.description = alg_cls.description
        self.usage_location = alg_cls.algorithm_usage_location
        self.algorithm_use = alg_cls.algorithm_use
        self.deprecated_by = alg_cls.deprecated_by
        self.standard_reference = alg_cls.standard_reference
        self.standard_status = alg_cls.standard_status
        self.standard_note = alg_cls.standard_note
        self.warning_enabled = bool(warning_enabled)
        self.warning_category = 'DeprecationWarning'
        self.used_in = tuple(used_in if used_in is not None
                             else _registry_usage_wiring(name, alg_cls))
        self.replacements = tuple(
            replacements if replacements is not None
            else _parse_replacements(alg_cls.deprecated_by,
                                     JWA.algorithms_registry))
        self.verification_available = self.algorithm_use == 'sig'
        self.action = self._build_action()

    def _build_action(self):
        """Compose the actionable recommendation for this entry."""
        if self.is_prohibited:
            return (
                "'%s' has registration status 'prohibited' and "
                "JWA.instantiate_alg refuses to use it; remove every "
                "use and migrate to an allowed algorithm." % self.name)
        if not self.is_deprecated:
            if self.standard_status == 'custom':
                return (
                    "'%s' is a library-specific custom name without a "
                    "published standards registration; interoperate "
                    "only with peers that support it and prefer a "
                    "standardized alternative for new deployments."
                    % self.name)
            return ("'%s' is an active registered algorithm; no "
                    "migration action is required." % self.name)

        parts = ["'%s' is deprecated in the algorithm registry"
                 % self.name]
        if self.standard_reference:
            parts.append('its standard standing is %s'
                         % self.standard_reference)
        if self.replacements:
            repl = ', '.join("'%s'" % r for r in self.replacements)
            parts.append('new deployments should use the fully-specified '
                         'replacement name(s) %s' % repl)
        elif self.deprecated_by:
            parts.append('preferred replacement: %s' % self.deprecated_by)
        parts.append('the legacy name remains legal and its signatures '
                     'still verify; this diagnostic does not disable it')
        if self.warning_enabled:
            parts.append('runtime DeprecationWarning reminders are '
                         'currently enabled')
        else:
            parts.append('to audit live usage, set '
                         'jwcrypto.jwa.default_warn_deprecated_algorithms '
                         '= True')
        return '; '.join(parts) + '.'

    def to_dict(self):
        """Return a JSON-serializable representation of the diagnostic."""
        return {
            'name': self.name,
            'registered': True,
            # Registration lifecycle status (registry state).
            'status': self.status,
            'registration_status': self.status,
            'lifecycle_status': self.status,
            'is_active': self.is_active,
            'is_deprecated': self.is_deprecated,
            'deprecated': self.is_deprecated,
            'is_prohibited': self.is_prohibited,
            'prohibited': self.is_prohibited,
            # Standard standing.
            'standard_status': self.standard_status,
            'standard_reference': self.standard_reference,
            'standard_document': self.standard_reference,
            'standard': self.standard_reference,
            'is_standard': self.standard_status == 'standard',
            'standard_note': self.standard_note,
            'description': self.description,
            # Actual usage location.
            'usage_location': self.usage_location,
            'algorithm_usage_location': self.usage_location,
            'algorithm_use': self.algorithm_use,
            'use': self.algorithm_use,
            'usage': self.algorithm_use,
            'used_in': list(self.used_in),
            'usage_locations': list(self.used_in),
            'locations': list(self.used_in),
            # Migration guidance.
            'deprecated_by': self.deprecated_by,
            'replacements': list(self.replacements),
            'replacement': list(self.replacements),
            'migrate_to': list(self.replacements),
            'recommended': list(self.replacements),
            # Runtime reminder switch state.
            'warning_enabled': self.warning_enabled,
            'warnings_enabled': self.warning_enabled,
            'warn_enabled': self.warning_enabled,
            'deprecation_warnings_enabled': self.warning_enabled,
            'warning_switch': 'default_warn_deprecated_algorithms',
            'warning_category': self.warning_category,
            # Verification compatibility guarantee.
            'verification_available': self.verification_available,
            'still_verifiable': self.verification_available,
            # Actionable summary.
            'action': self.action,
            'recommendation': self.action,
            'advice': self.action,
        }

    def as_dict(self):
        """Alias for :meth:`to_dict`."""
        return self.to_dict()

    def render(self):
        """Render this entry as a human-readable diagnostic block."""
        lines = [
            '- %s [registration status: %s]' % (self.name, self.status),
            '    description: %s' % self.description,
            '    standard standing: %s (%s)' % (
                self.standard_reference or 'no published reference',
                self.standard_status),
        ]
        if self.standard_note:
            lines.append('    standard note: %s' % self.standard_note)
        lines.append('    usage location: %s; algorithm use: %s' % (
            self.usage_location, self.algorithm_use))
        for location in self.used_in:
            lines.append('    used in: %s' % location)
        if self.deprecated_by:
            lines.append('    deprecated_by: %s' % self.deprecated_by)
        if self.replacements:
            described = []
            for replacement in self.replacements:
                ref = JWA.algorithms_registry[replacement].standard_reference
                described.append('%s (%s)' % (
                    replacement, ref or 'custom name'))
            lines.append('    preferred replacements: %s'
                         % ', '.join(described))
        lines.append('    runtime reminder switch: '
                     'default_warn_deprecated_algorithms=%s'
                     % ('on' if self.warning_enabled else 'off'))
        lines.append('    legacy verification: %s' % (
            'still supported for valid signatures'
            if self.verification_available
            else 'n/a (not a signature algorithm)'))
        lines.append('    action: %s' % self.action)
        return '\n'.join(lines)

    def get(self, key, default=None):
        """Mapping-style lookup into :meth:`to_dict`."""
        return self.to_dict().get(key, default)

    def __getitem__(self, key):
        return self.to_dict()[key]

    def __contains__(self, key):
        return key in self.to_dict()

    def __eq__(self, other):
        if isinstance(other, AlgorithmDiagnostic):
            return self.to_dict() == other.to_dict()
        if isinstance(other, dict):
            return self.to_dict() == other
        return NotImplemented

    def __repr__(self):
        return '<AlgorithmDiagnostic %s status=%s>' % (
            self.name, self.status)

    def __str__(self):
        return self.render()


class DeprecationReport:
    """Registry-wide deprecation diagnostics snapshot.

    Holds one :class:`AlgorithmDiagnostic` per registered algorithm and
    the state of the runtime reminder switch captured at build time.

    The report is iterable over every diagnostic, supports lookup by
    algorithm name (``report['EdDSA']``) and exposes the filtered
    ``deprecated``/``prohibited`` views.  Use :meth:`render` (or
    ``str(report)``) for the actionable text summary and :meth:`to_dict`
    for structured data.
    """

    def __init__(self, diagnostics, *, warning_enabled):
        self._diagnostics = tuple(diagnostics)
        self.warning_enabled = bool(warning_enabled)
        self._by_name = {diag.name: diag for diag in self._diagnostics}

    # -- collection views -------------------------------------------------

    @property
    def entries(self):
        """All diagnostics in registry iteration order."""
        return self._diagnostics

    @property
    def algorithms(self):
        """All diagnostics in registry iteration order."""
        return self._diagnostics

    @property
    def diagnostics(self):
        """All diagnostics in registry iteration order."""
        return self._diagnostics

    @property
    def all(self):
        """All diagnostics in registry iteration order."""
        return self._diagnostics

    @property
    def active(self):
        """Diagnostics whose registry status is ``'active'``."""
        return tuple(d for d in self._diagnostics if d.is_active)

    @property
    def deprecated(self):
        """Diagnostics whose registry status is ``'deprecated'``."""
        return tuple(d for d in self._diagnostics if d.is_deprecated)

    @property
    def deprecated_algorithms(self):
        """Diagnostics whose registry status is ``'deprecated'``."""
        return self.deprecated

    @property
    def deprecated_entries(self):
        """Diagnostics whose registry status is ``'deprecated'``."""
        return self.deprecated

    @property
    def prohibited(self):
        """Diagnostics whose registry status is ``'prohibited'``."""
        return tuple(d for d in self._diagnostics if d.is_prohibited)

    @property
    def names(self):
        """All registered algorithm names in registry order."""
        return [d.name for d in self._diagnostics]

    @property
    def deprecated_names(self):
        """Names of deprecated registered algorithms."""
        return [d.name for d in self.deprecated]

    @property
    def recommendations(self):
        """Actionable recommendation strings for deprecated entries."""
        return [d.action for d in self.deprecated]

    @property
    def warnings_enabled(self):
        """Whether the runtime deprecation reminder switch is on."""
        return self.warning_enabled

    @property
    def warn_enabled(self):
        """Whether the runtime deprecation reminder switch is on."""
        return self.warning_enabled

    def get(self, name, default=None):
        """Return the diagnostic for ``name`` or ``default``."""
        return self._by_name.get(name, default)

    def to_dict(self):
        """Return a JSON-serializable structured report."""
        return {
            'warning_enabled': self.warning_enabled,
            'warnings_enabled': self.warning_enabled,
            'warn_enabled': self.warning_enabled,
            'default_warn_deprecated_algorithms': self.warning_enabled,
            'runtime_switch': {
                'name': 'default_warn_deprecated_algorithms',
                'enabled': self.warning_enabled,
                'category': 'DeprecationWarning',
                'toggle_on': (
                    'jwcrypto.jwa.default_warn_deprecated_algorithms '
                    '= True'),
            },
            'counts': {
                'total': len(self._diagnostics),
                'active': len(self.active),
                'deprecated': len(self.deprecated),
                'prohibited': len(self.prohibited),
            },
            'algorithms': [d.to_dict() for d in self._diagnostics],
            'entries': [d.to_dict() for d in self._diagnostics],
            'diagnostics': [d.to_dict() for d in self._diagnostics],
            'deprecated': [d.to_dict() for d in self.deprecated],
            'deprecated_algorithms': [
                d.to_dict() for d in self.deprecated],
            'prohibited': [d.to_dict() for d in self.prohibited],
            'deprecated_names': self.deprecated_names,
        }

    def as_dict(self):
        """Alias for :meth:`to_dict`."""
        return self.to_dict()

    def to_json(self, indent=2):
        """Serialize :meth:`to_dict` as a JSON string."""
        return json.dumps(self.to_dict(), indent=indent, sort_keys=True)

    def render(self, include_active=False):
        """Render the actionable text deprecation summary.

        By default only deprecated/prohibited entries are shown; pass
        ``include_active=True`` to list every registered algorithm.
        """
        counts = self.to_dict()['counts']
        state = 'ENABLED' if self.warning_enabled else 'DISABLED'
        lines = [
            'JWCrypto algorithm registry deprecation summary',
            '=' * 60,
            'Runtime deprecation reminders: %s' % state,
            '  switch: jwcrypto.jwa.default_warn_deprecated_algorithms '
            '= %s' % self.warning_enabled,
            '  when enabled, instantiating a deprecated algorithm emits '
            'a DeprecationWarning',
            'Registry: %(total)d algorithm(s) total; %(active)d active, '
            '%(deprecated)d deprecated, %(prohibited)d prohibited.'
            % counts,
        ]
        if include_active:
            focus = list(self._diagnostics)
            heading = 'All registered entries:'
        else:
            focus = list(self.prohibited) + list(self.deprecated)
            heading = 'Deprecated/prohibited entries - actionable summary:'
        if focus:
            lines.extend(['', heading])
            for diag in focus:
                lines.extend(['', diag.render()])
        else:
            lines.append('No deprecated or prohibited algorithms '
                         'registered.')
        lines.extend([
            '',
            'This summary is diagnostic only. It does not remove, '
            'disable or reject any registered algorithm; legacy names '
            'such as EdDSA continue to verify valid signatures with '
            'the same results as before.',
        ])
        return '\n'.join(lines)

    def __getitem__(self, name):
        return self._by_name[name]

    def __contains__(self, name):
        return name in self._by_name

    def __iter__(self):
        return iter(self._diagnostics)

    def __len__(self):
        return len(self._diagnostics)

    def __repr__(self):
        return ('<DeprecationReport total=%d deprecated=%d '
                'warning_enabled=%s>' % (
                    len(self._diagnostics), len(self.deprecated),
                    self.warning_enabled))

    def __str__(self):
        return self.render()


class JWA:
    """JWA Signing Algorithms.

    This class provides access to all JWA algorithms.
    """

    algorithms_registry = {
        'HS256': _HS256,
        'HS384': _HS384,
        'HS512': _HS512,
        'RS256': _RS256,
        'RS384': _RS384,
        'RS512': _RS512,
        'ES256': _ES256,
        'ES256K': _ES256K,
        'ES384': _ES384,
        'ES512': _ES512,
        'PS256': _PS256,
        'PS384': _PS384,
        'PS512': _PS512,
        'none': _None,
        'RSA1_5': _Rsa15,
        'RSA-OAEP': _RsaOaep,
        'RSA-OAEP-256': _RsaOaep256,
        'A128KW': _A128KW,
        'A192KW': _A192KW,
        'A256KW': _A256KW,
        'dir': _Direct,
        'ECDH-ES': _EcdhEs,
        'ECDH-ES+A128KW': _EcdhEsAes128Kw,
        'ECDH-ES+A192KW': _EcdhEsAes192Kw,
        'ECDH-ES+A256KW': _EcdhEsAes256Kw,
        'EdDSA': _EdDsa,
        'A128GCMKW': _A128GcmKw,
        'A192GCMKW': _A192GcmKw,
        'A256GCMKW': _A256GcmKw,
        'PBES2-HS256+A128KW': _Pbes2Hs256A128Kw,
        'PBES2-HS384+A192KW': _Pbes2Hs384A192Kw,
        'PBES2-HS512+A256KW': _Pbes2Hs512A256Kw,
        'A128CBC-HS256': _A128CbcHs256,
        'A192CBC-HS384': _A192CbcHs384,
        'A256CBC-HS512': _A256CbcHs512,
        'A128GCM': _A128Gcm,
        'A192GCM': _A192Gcm,
        'A256GCM': _A256Gcm,
        'BP256R1': _BP256R1,
        'BP384R1': _BP384R1,
        'BP512R1': _BP512R1,
        'Ed25519': _Ed25519,
        'Ed448': _Ed448,
        'ML-DSA-44': _MLDSA44,
        'ML-DSA-65': _MLDSA65,
        'ML-DSA-87': _MLDSA87,
    }

    @classmethod
    def instantiate_alg(cls, name, use=None):
        alg = cls.algorithms_registry[name]
        if use is not None and alg.algorithm_use != use:
            raise KeyError
        if alg.status == 'prohibited':
            raise InvalidJWAAlgorithm(
                '%s is prohibited and must not be used' % name)
        if alg.status == 'deprecated' and default_warn_deprecated_algorithms:
            msg = '%s is deprecated' % name
            if alg.deprecated_by:
                msg += '; use %s instead' % alg.deprecated_by
            warnings.warn(msg, DeprecationWarning, stacklevel=4)
        return alg()

    @classmethod
    def signing_alg(cls, name):
        try:
            return cls.instantiate_alg(name, use='sig')
        except KeyError:
            raise InvalidJWAAlgorithm('%s is not a valid Signing algorithm'
                                      ' name' % name) from None

    @classmethod
    def keymgmt_alg(cls, name):
        try:
            return cls.instantiate_alg(name, use='kex')
        except KeyError:
            raise InvalidJWAAlgorithm('%s is not a valid Key Management'
                                      ' algorithm name' % name) from None

    @classmethod
    def encryption_alg(cls, name):
        try:
            return cls.instantiate_alg(name, use='enc')
        except KeyError:
            raise InvalidJWAAlgorithm('%s is not a valid Encryption'
                                      ' algorithm name' % name) from None

    # -- Deprecation diagnostics -----------------------------------------

    @classmethod
    def algorithm_diagnostic(cls, name):
        """Return an :class:`AlgorithmDiagnostic` for one registered name.

        The diagnostic is built solely from the registered algorithm
        class metadata and the current value of
        :data:`default_warn_deprecated_algorithms`.  It is a read-only
        inspection: the algorithm class is not instantiated and no
        warning is emitted.

        :param name: A name present in :attr:`algorithms_registry`.
        :raises InvalidJWAAlgorithm: if ``name`` is not registered.
        """
        try:
            alg_cls = cls.algorithms_registry[name]
        except KeyError:
            raise InvalidJWAAlgorithm(
                '%s is not a registered algorithm name' % name) from None
        replacements = _parse_replacements(alg_cls.deprecated_by,
                                           cls.algorithms_registry)
        return AlgorithmDiagnostic(
            name, alg_cls,
            warning_enabled=default_warn_deprecated_algorithms,
            used_in=_registry_usage_wiring(name, alg_cls),
            replacements=replacements)

    @classmethod
    def deprecation_report(cls):
        """Build a :class:`DeprecationReport` for the whole registry.

        The report classifies every registered name by its registration
        status (``active``/``deprecated``/``prohibited``), records its
        standard standing and actual usage locations, and captures the
        state of the runtime deprecation reminder switch.

        This is diagnostic only: it has no effect on signing,
        verification or the allowed-algorithm lists.
        """
        diagnostics = [cls.algorithm_diagnostic(name)
                       for name in cls.algorithms_registry]
        return DeprecationReport(
            diagnostics,
            warning_enabled=default_warn_deprecated_algorithms)

    @classmethod
    def deprecation_summary(cls, include_active=False):
        """Return the actionable, human-readable deprecation summary.

        :param include_active: When ``False`` (the default) only
            deprecated/prohibited entries are summarized; when ``True``
            every registered algorithm is included.
        """
        return cls.deprecation_report().render(
            include_active=include_active)

    @classmethod
    def deprecation_diagnostics(cls):
        """Alias for :meth:`deprecation_report`."""
        return cls.deprecation_report()

    @classmethod
    def deprecated_algorithms(cls):
        """Return the names of registered algorithms with status
        ``'deprecated'`` (in registry order)."""
        return [name for name, alg in cls.algorithms_registry.items()
                if alg.status == 'deprecated']

    @classmethod
    def prohibited_algorithms(cls):
        """Return the names of registered algorithms with status
        ``'prohibited'`` (in registry order)."""
        return [name for name, alg in cls.algorithms_registry.items()
                if alg.status == 'prohibited']

    @classmethod
    def algorithm_info(cls, name):
        """Alias for :meth:`algorithm_diagnostic`."""
        return cls.algorithm_diagnostic(name)

    @classmethod
    def algorithm_deprecation_info(cls, name):
        """Alias for :meth:`algorithm_diagnostic`."""
        return cls.algorithm_diagnostic(name)

    @classmethod
    def deprecation_info(cls, name=None):
        """Return one :class:`AlgorithmDiagnostic` for ``name`` or the
        full :class:`DeprecationReport` when ``name`` is ``None``."""
        if name is None:
            return cls.deprecation_report()
        return cls.algorithm_diagnostic(name)

    @classmethod
    def get_deprecation_report(cls):
        """Alias for :meth:`deprecation_report`."""
        return cls.deprecation_report()

    @classmethod
    def get_deprecation_summary(cls, include_active=False):
        """Alias for :meth:`deprecation_summary`."""
        return cls.deprecation_summary(include_active=include_active)


# Module-level diagnostic convenience API ---------------------------------

def algorithm_diagnostic(name):
    """Return the :class:`AlgorithmDiagnostic` for a registered name.

    Module-level wrapper around :meth:`JWA.algorithm_diagnostic`.
    """
    return JWA.algorithm_diagnostic(name)


def algorithm_diagnostics(name=None):
    """Return diagnostics for one algorithm, or the full report.

    With ``name=None`` (the default) this returns the
    :class:`DeprecationReport` for the whole registry; with a name it
    returns the single :class:`AlgorithmDiagnostic` for that name.
    """
    if name is None:
        return JWA.deprecation_report()
    return JWA.algorithm_diagnostic(name)


def diagnose_algorithm(name):
    """Alias for :func:`algorithm_diagnostic`."""
    return JWA.algorithm_diagnostic(name)


def algorithm_info(name):
    """Alias for :func:`algorithm_diagnostic`."""
    return JWA.algorithm_info(name)


def algorithm_deprecation_info(name):
    """Alias for :func:`algorithm_diagnostic`."""
    return JWA.algorithm_deprecation_info(name)


def deprecated_algorithms():
    """Module-level wrapper for :meth:`JWA.deprecated_algorithms`."""
    return JWA.deprecated_algorithms()


def prohibited_algorithms():
    """Module-level wrapper for :meth:`JWA.prohibited_algorithms`."""
    return JWA.prohibited_algorithms()


def deprecation_info(name=None):
    """Return one diagnostic for ``name`` or the full report."""
    return JWA.deprecation_info(name)


def deprecation_report():
    """Return the registry-wide :class:`DeprecationReport`.

    Module-level wrapper around :meth:`JWA.deprecation_report`.
    """
    return JWA.deprecation_report()


def deprecation_diagnostics():
    """Alias for :func:`deprecation_report`."""
    return JWA.deprecation_report()


def deprecation_summary(include_active=False):
    """Return the actionable deprecation summary as text.

    Module-level wrapper around :meth:`JWA.deprecation_summary`.
    """
    return JWA.deprecation_summary(include_active=include_active)


def get_deprecation_report():
    """Alias for :func:`deprecation_report`."""
    return JWA.deprecation_report()


def get_deprecation_summary(include_active=False):
    """Alias for :func:`deprecation_summary`."""
    return JWA.deprecation_summary(include_active=include_active)


def print_deprecation_summary(include_active=False):
    """Print the actionable deprecation summary to stdout.

    Returns the underlying :class:`DeprecationReport` so callers can
    inspect the structured data as well.
    """
    report = JWA.deprecation_report()
    print(report.render(include_active=include_active))
    return report


def main(argv=None):
    """Command-line diagnostic entry point (``python -m jwcrypto.jwa``).

    Prints the deprecation summary.  Pass ``--json`` for the structured
    report and ``--all`` to include active algorithms.
    """
    args = list(sys.argv[1:] if argv is None else argv)
    as_json = '--json' in args
    include_active = '--all' in args or '--include-active' in args
    report = JWA.deprecation_report()
    if as_json:
        print(report.to_json())
    else:
        print(report.render(include_active=include_active))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
