# Copyright (C) 2026 JWCrypto Project Contributors - see LICENSE file

"""Tests for the registry-driven deprecation diagnostics.

These tests cover the actionable deprecation summary added for the
planned retirement of the polymorphic ``EdDSA`` algorithm name
(RFC 8037) in favour of the fully-specified ``Ed25519``/``Ed448``
names (RFC 9864).  The diagnostics must be read-only and must not
change legitimate signing/verification behaviour.
"""

import contextlib
import io
import json
import unittest
import warnings

from jwcrypto import jwa
from jwcrypto import jws
from jwcrypto import jwk
from jwcrypto.common import InvalidJWAAlgorithm


class TestDeprecationDiagnostics(unittest.TestCase):

    def setUp(self):
        self._old_switch = jwa.default_warn_deprecated_algorithms
        jwa.default_warn_deprecated_algorithms = False

    def tearDown(self):
        jwa.default_warn_deprecated_algorithms = self._old_switch

    def test_report_classifies_eddsa_by_registration_state(self):
        report = jwa.JWA.deprecation_report()
        diag = report['EdDSA']

        # Registration lifecycle status drives the classification.
        self.assertEqual(diag.status, 'deprecated')
        self.assertTrue(diag.is_deprecated)
        self.assertFalse(diag.is_prohibited)
        self.assertEqual(report.deprecated_names, ['EdDSA'])
        self.assertEqual(report.prohibited, ())
        self.assertEqual(report['EdDSA'].status, 'deprecated')

        # The structured dict exposes the same facts.
        data = diag.to_dict()
        self.assertEqual(data['registration_status'], 'deprecated')
        self.assertTrue(data['is_deprecated'])
        report_data = report.to_dict()
        self.assertEqual(report_data['counts']['deprecated'], 1)
        self.assertEqual(report_data['counts']['total'],
                         len(jwa.JWA.algorithms_registry))

    def test_report_distinguishes_standard_standing(self):
        report = jwa.deprecation_report()

        eddsa = report['EdDSA']
        self.assertEqual(eddsa.standard_status, 'standard')
        self.assertEqual(eddsa.standard_reference, 'RFC 8037')
        self.assertIn('RFC 9864', eddsa.standard_note)
        self.assertIn('crv', eddsa.standard_note)

        ed25519 = report['Ed25519']
        self.assertEqual(ed25519.status, 'active')
        self.assertEqual(ed25519.standard_reference, 'RFC 9864')
        self.assertEqual(ed25519.standard_status, 'standard')

        ed448 = report['Ed448']
        self.assertEqual(ed448.standard_reference, 'RFC 9864')

        # Library-specific unregistered names are classified as custom.
        for name in ('BP256R1', 'BP384R1', 'BP512R1'):
            bp = report[name]
            self.assertEqual(bp.standard_status, 'custom')
            self.assertIsNone(bp.standard_reference)

    def test_report_distinguishes_actual_usage_location(self):
        diag = jwa.algorithm_diagnostic('EdDSA')
        self.assertEqual(diag.usage_location, 'alg')
        self.assertEqual(diag.algorithm_use, 'sig')
        self.assertEqual(diag['usage_location'], 'alg')
        self.assertEqual(diag['algorithm_use'], 'sig')

        wiring = '\n'.join(diag.used_in)
        self.assertIn('JWA registry', wiring)
        # EdDSA is still wired into the default JWS/JWT allowlist.
        self.assertIn('jws.default_allowed_algs', wiring)

        # The report exposes the same location facts for every entry.
        for entry in jwa.deprecation_report():
            self.assertIn(entry.usage_location, ('alg', 'enc'))
            self.assertIn(entry.algorithm_use, ('sig', 'kex', 'enc'))
            self.assertTrue(entry.used_in)

    def test_report_reports_runtime_reminder_switch(self):
        report = jwa.deprecation_report()
        self.assertFalse(report.warning_enabled)
        self.assertFalse(report.to_dict()['runtime_switch']['enabled'])
        self.assertEqual(
            report.to_dict()['runtime_switch']['name'],
            'default_warn_deprecated_algorithms')
        self.assertIn('default_warn_deprecated_algorithms = True',
                      report.to_dict()['runtime_switch']['toggle_on'])
        self.assertIn('DISABLED', str(report))

        jwa.default_warn_deprecated_algorithms = True
        enabled = jwa.deprecation_report()
        self.assertTrue(enabled.warning_enabled)
        self.assertTrue(enabled['EdDSA']['warning_enabled'])
        self.assertIn('ENABLED', str(enabled))
        self.assertIn('currently enabled', enabled['EdDSA']['action'])

    def test_summary_is_actionable_and_names_replacements(self):
        summary = jwa.deprecation_summary()
        self.assertIn('EdDSA', summary)
        self.assertIn('deprecated', summary.lower())
        self.assertIn('RFC 8037', summary)
        self.assertIn('RFC 9864', summary)
        self.assertIn('Ed25519', summary)
        self.assertIn('Ed448', summary)
        self.assertIn('action:', summary)
        self.assertIn('default_warn_deprecated_algorithms', summary)
        # The summary must reassure that verification is unchanged.
        self.assertIn('verify', summary.lower())

        diag = jwa.algorithm_diagnostic('EdDSA')
        self.assertEqual(diag.replacements, ('Ed25519', 'Ed448'))
        self.assertEqual(diag['replacements'], ['Ed25519', 'Ed448'])
        self.assertTrue(diag.verification_available)
        self.assertIn("'Ed25519'", diag.action)
        self.assertIn("'Ed448'", diag.action)

    def test_diagnostics_are_side_effect_free(self):
        jwa.default_warn_deprecated_algorithms = True
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            jwa.deprecation_report()
            jwa.deprecation_summary()
            jwa.algorithm_diagnostic('EdDSA')
            jwa.JWA.deprecation_report()
        self.assertEqual(caught, [])

    def test_report_is_serializable_and_mapping_friendly(self):
        report = jwa.deprecation_report()
        payload = json.loads(report.to_json())
        self.assertEqual(payload['deprecated_names'], ['EdDSA'])

        # Report lookup by name and iteration.
        self.assertIn('EdDSA', report)
        self.assertNotIn('DoesNotExist', report)
        self.assertEqual(len(report), len(jwa.JWA.algorithms_registry))
        self.assertEqual({d.name for d in report},
                         set(jwa.JWA.algorithms_registry))
        self.assertIsNone(report.get('DoesNotExist'))
        self.assertIs(report.get('EdDSA'), report['EdDSA'])

        # Diagnostic mapping access mirrors to_dict().
        diag = report['EdDSA']
        self.assertEqual(diag['name'], 'EdDSA')
        self.assertEqual(diag.get('missing', 'dflt'), 'dflt')
        self.assertIn('action', diag)
        self.assertEqual(diag, diag.to_dict())

    def test_unknown_algorithm_raises(self):
        with self.assertRaises(InvalidJWAAlgorithm):
            jwa.algorithm_diagnostic('NotAnAlgorithm')
        with self.assertRaises(InvalidJWAAlgorithm):
            jwa.JWA.algorithm_diagnostic('NotAnAlgorithm')
        report = jwa.deprecation_report()
        self.assertRaises(KeyError, report.__getitem__, 'NotAnAlgorithm')
        self.assertIsNone(report.get('NotAnAlgorithm'))

    def test_cli_entry_point(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = jwa.main(['--json'])
        self.assertEqual(rc, 0)
        data = json.loads(buf.getvalue())
        self.assertEqual(data['deprecated_names'], ['EdDSA'])

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = jwa.main(['--all'])
        self.assertEqual(rc, 0)
        text = buf.getvalue()
        self.assertIn('HS256', text)  # active entries included with --all
        self.assertIn('EdDSA', text)

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            returned = jwa.print_deprecation_summary()
        self.assertIsInstance(returned, jwa.DeprecationReport)
        self.assertIn('EdDSA', buf.getvalue())

    def test_module_aliases_point_to_same_api(self):
        self.assertIsInstance(jwa.deprecation_report(),
                              jwa.DeprecationReport)
        self.assertIsInstance(jwa.deprecation_diagnostics(),
                              jwa.DeprecationReport)
        self.assertIsInstance(jwa.get_deprecation_report(),
                              jwa.DeprecationReport)
        self.assertIsInstance(jwa.diagnose_algorithm('EdDSA'),
                              jwa.AlgorithmDiagnostic)
        self.assertEqual(jwa.get_deprecation_summary(),
                         jwa.deprecation_summary())
        self.assertEqual(jwa.JWA.deprecation_summary(),
                         jwa.deprecation_summary())


class TestEdNamesStillVerify(unittest.TestCase):
    """The diagnostics must not change legitimate verification results."""

    def _roundtrip(self, alg, crv):
        if crv not in jwk.ImplementedOkpCurves:
            self.skipTest('%s not supported' % crv)
        payload = b'Deprecation diagnostics must not break verification'
        key = jwk.JWK.generate(kty='OKP', crv=crv)

        token = jws.JWS(payload)
        token.add_signature(key, None,
                            json.dumps({'alg': alg}), None)
        serialized = token.serialize(compact=True)

        verifier = jws.JWS()
        verifier.deserialize(serialized, key)
        self.assertTrue(verifier.is_valid)
        self.assertEqual(verifier.payload, payload)

        # Verification with an explicit algorithm and the public key.
        public_verifier = jws.JWS()
        public_verifier.deserialize(serialized, key.public(), alg=alg)
        self.assertTrue(public_verifier.is_valid)

    def test_legacy_eddsa_with_ed25519(self):
        self._roundtrip('EdDSA', 'Ed25519')

    def test_legacy_eddsa_with_ed448(self):
        self._roundtrip('EdDSA', 'Ed448')

    def test_curve_specific_ed25519(self):
        self._roundtrip('Ed25519', 'Ed25519')

    def test_curve_specific_ed448(self):
        self._roundtrip('Ed448', 'Ed448')

    def test_eddsa_still_in_default_allowed_algs(self):
        from jwcrypto.jws import default_allowed_algs
        for name in ('EdDSA', 'Ed25519', 'Ed448'):
            self.assertIn(name, default_allowed_algs)

    def test_deprecation_warning_does_not_break_verification(self):
        old = jwa.default_warn_deprecated_algorithms
        try:
            jwa.default_warn_deprecated_algorithms = True
            if 'Ed25519' not in jwk.ImplementedOkpCurves:
                self.skipTest('Ed25519 not supported')
            key = jwk.JWK.generate(kty='OKP', crv='Ed25519')
            payload = b'warning switch on, verification unchanged'
            token = jws.JWS(payload)
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter('always')
                token.add_signature(key, None,
                                    json.dumps({'alg': 'EdDSA'}), None)
                serialized = token.serialize(compact=True)
                verifier = jws.JWS()
                verifier.deserialize(serialized, key)
                self.assertTrue(verifier.is_valid)
            # Signing via the registry path triggers the opt-in warning,
            # but the signature is produced and verified normally.
            self.assertTrue(any(
                issubclass(w.category, DeprecationWarning) for w in caught))
        finally:
            jwa.default_warn_deprecated_algorithms = old


if __name__ == '__main__':
    unittest.main()
