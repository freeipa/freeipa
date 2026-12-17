#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#

"""
ML-DSA (post-quantum) certificate integration tests.

Reuses :class:`~ipatests.test_integration.test_cert.TestInstallMasterClient`
for legacy certmonger/profile scenarios. All PQC install options, helpers,
and ML-DSA-specific test classes live in this module; ``test_cert.py`` is
unchanged for RSA/default reference. ML-DSA rekey/resubmit/expiry tests
are on :class:`TestInstallMasterClientMLDSACA`.
"""

# pylint: disable=no-member
# IntegrationTest provides master/clients/replicas via pytest fixtures, which
# pylint cannot detect. Master/client classes also mix in PQCCertHelpers.

import os
import random
import string
import time

import pytest

from ipaplatform.paths import paths
from ipapython.dn import DN

from ipatests.pytest_ipa.integration import tasks
from ipatests.test_integration.base import IntegrationTest
from ipatests.test_integration.test_cert import TestInstallMasterClient


def _expected_ml_dsa_httpd_public_key_label(ipa_key_type):
    """Expected substring on openssl x509 Public-Key output for httpd."""
    if not ipa_key_type:
        return None
    kt = ipa_key_type.strip().lower()
    if not kt.startswith('mldsa'):
        return None
    if kt == 'mldsa':
        return 'ML-DSA-65'
    if ':' in ipa_key_type:
        strength = ipa_key_type.split(':', 1)[1].strip()
        if strength.isdigit():
            return 'ML-DSA-{}'.format(strength)
    return None


def _mldsa_openssl_algorithm(ipa_key_type, mldsa_cert_keygen=None):
    """OpenSSL ``genpkey -algorithm`` name for ML-DSA CSRs."""
    if mldsa_cert_keygen:
        return mldsa_cert_keygen
    label = _expected_ml_dsa_httpd_public_key_label(ipa_key_type)
    return label or 'ML-DSA-65'


class PQCMasterClientInstallBase(TestInstallMasterClient):
    """PQC install on top of TestInstallMasterClient coverage.

    Overrides install() to pass --key-type-size / --ca-key-type for a
    master+client line topology, and keeps the inherited certmonger/profile
    tests from TestInstallMasterClient.

    Attributes:
        ipa_key_type: ML-DSA key size for IPA service certs
            (e.g., 'mldsa:65')
        ca_key_type: ML-DSA key size for CA signing keys
            (e.g., 'mldsa:87')
        mldsa_cert_keygen: OpenSSL algorithm name for certmonger
            (e.g., 'ML-DSA-65')
    """

    ipa_key_type = None
    ca_key_type = None
    mldsa_cert_keygen = None

    @classmethod
    def _install_line_master_client_with_pqc(cls, mh):
        extra_args = []
        if cls.domain_level is not None:
            domain_level = cls.domain_level
        else:
            domain_level = cls.master.config.domain_level

        if cls.token_password:
            extra_args.extend(('--token-password', cls.token_password,))
        if cls.ipa_key_type:
            extra_args.extend(['--key-type-size', cls.ipa_key_type])
        if cls.ca_key_type:
            extra_args.extend(['--ca-key-type', cls.ca_key_type])

        tasks.install_master(
            cls.master,
            setup_dns=True,
            domain_level=domain_level,
            random_serial=cls.random_serial,
            extra_args=extra_args,
        )
        tasks.add_a_records_for_hosts_in_master_domain(cls.master)
        tasks.install_clients([cls.master], cls.clients)

    @classmethod
    def install(cls, mh):
        cls._install_line_master_client_with_pqc(mh)
        result = cls.clients[0].run_command(['date', '+%Y-%m-%d %H:%M:%S'])
        cls.since = result.stdout_text.strip()

    def test_getcert_list_profile(self):
        """Profile listing plus ML-DSA httpd public key when applicable."""
        super().test_getcert_list_profile()
        ml_label = _expected_ml_dsa_httpd_public_key_label(self.ipa_key_type)
        if ml_label:
            pk = self.master.run_command(
                'openssl x509 -text -noout -in %s | grep Public-Key'
                % paths.HTTPD_CERT_FILE
            ).stdout_text
            assert ml_label in pk


class PQCCertHelpers:
    """Helpers for ML-DSA CSR/certmonger enrollment and rekey checks."""

    mldsa_cert_keygen = 'ML-DSA-65'

    def _mldsa_algorithm(self):
        return _mldsa_openssl_algorithm(
            self.ipa_key_type, self.mldsa_cert_keygen
        )

    def _require_openssl_mldsa(self, host=None, algorithm=None):
        host = host or self.master
        probe = os.path.join(paths.OPENSSL_PRIVATE_DIR, '.mldsa-probe.key')
        algo = algorithm or self._mldsa_algorithm()
        try:
            gen = host.run_command(
                ['openssl', 'genpkey', '-algorithm', algo, '-out', probe],
                raiseonerr=False,
            )
            if gen.returncode != 0:
                pytest.skip(
                    'OpenSSL on %s cannot generate %s keys (need OpenSSL '
                    'with ML-DSA support).' % (host.hostname, algo)
                )
        finally:
            host.run_command(['rm', '-f', probe], raiseonerr=False)

    def _generate_user_csr(self, user, stem, key_type='rsa'):
        csr_file = os.path.join(paths.OPENSSL_DIR, '%s.csr' % stem)
        key_file = os.path.join(paths.OPENSSL_PRIVATE_DIR, '%s.key' % stem)
        if key_type == 'rsa':
            self.master.run_command([
                'openssl', 'req', '-newkey', 'rsa:2048', '-keyout', key_file,
                '-nodes', '-out', csr_file, '-subj', '/CN=' + user,
            ])
        elif key_type == 'mldsa':
            self._require_openssl_mldsa(self.master)
            algo = self._mldsa_algorithm()
            self.master.run_command(
                ['openssl', 'genpkey', '-algorithm', algo, '-out', key_file]
            )
            self.master.run_command([
                'openssl', 'req', '-new', '-key', key_file, '-out', csr_file,
                '-subj', '/CN=' + user,
            ])
        else:
            raise ValueError(key_type)
        return csr_file, key_file

    def _ipa_user_cert_request(self, user, csr_file, cert_file):
        self.master.run_command([
            'ipa', 'cert-request', '--principal', user,
            '--certificate-out', cert_file, csr_file,
        ])

    def _assert_user_cert_public_key(self, cert_file, key_type):
        pk = self.master.run_command(
            'openssl x509 -in %s -noout -text | grep Public-Key' % cert_file
        ).stdout_text
        if key_type == 'rsa':
            assert 'RSA Public-Key' in pk or '2048 bit' in pk, pk
        elif key_type == 'mldsa':
            assert self._mldsa_algorithm() in pk, pk
        else:
            raise ValueError(key_type)

    def _issue_user_certs(self, user, key_specs):
        ldap = self.master.ldap_connect()
        tasks.kinit_admin(self.master)
        try:
            tasks.user_add(self.master, user)
            for stem, key_type in key_specs:
                csr_file, key_file = self._generate_user_csr(
                    user, stem, key_type
                )
                cert_file = os.path.join(
                    paths.OPENSSL_CERTS_DIR, '%s.crt' % stem
                )
                self._ipa_user_cert_request(user, csr_file, cert_file)
                self._assert_user_cert_public_key(cert_file, key_type)
                self.master.run_command(
                    ['rm', '-f', csr_file, key_file, cert_file],
                    raiseonerr=False
                )
            entry = ldap.get_entry(
                DN(('uid', user), ('cn', 'users'), ('cn', 'accounts'),
                   self.master.domain.basedn)
            )
            assert len(entry.get('usercertificate')) == len(key_specs)
        finally:
            self.master.run_command(
                ['ipa', 'user-del', user],
                raiseonerr=False
            )
            tasks.kdestroy_all(self.master)

    def _getcert_request_host_cert(self, host, req_id, keygen=None,
                                   key_size=None,
                                   profile='caIPAserviceCert',
                                   auto_renew=True):
        certfile = os.path.join(paths.OPENSSL_CERTS_DIR, '%s.pem' % req_id)
        keyfile = os.path.join(paths.OPENSSL_PRIVATE_DIR, '%s.key' % req_id)
        hostname = host.hostname
        host.run_command(['rm', '-f', certfile, keyfile], raiseonerr=False)
        cmd_arg = [
            'getcert', 'request', '-c', 'ipa', '-I', req_id,
            '-k', keyfile, '-f', certfile,
            '-D', hostname, '-K', 'host/%s' % hostname,
            '-N', 'CN={}'.format(hostname),
            '-U', 'id-kp-clientAuth', '-T', profile,
        ]
        if keygen:
            cmd_arg.extend(['-G', keygen])
            if key_size is not None:
                cmd_arg.extend(['-g', str(key_size)])
        if not auto_renew:
            cmd_arg.append('-R')
        result = host.run_command(cmd_arg)
        assert (
            'New signing request "%s" added.\n' % req_id in result.stdout_text
        )
        status = tasks.wait_for_request(host, req_id, 300)
        assert status == 'MONITORING', (
            'certmonger request %s is in state %s' % (req_id, status)
        )
        list_out = host.run_command(
            ['getcert', 'list', '-i', req_id]
        ).stdout_text
        assert 'profile: %s' % profile in list_out
        return certfile

    def _cleanup_getcert_request(
            self, host, req_id=None, certfile=None, extra_files=None):
        cmd = ['getcert', 'stop-tracking']
        if req_id:
            cmd.extend(['-i', req_id])
        if certfile:
            cmd.extend(['-f', certfile])
        if req_id or certfile:
            host.run_command(cmd, raiseonerr=False)

        files = []
        if req_id:
            files.extend([
                os.path.join(paths.OPENSSL_CERTS_DIR, '%s.pem' % req_id),
                os.path.join(paths.OPENSSL_PRIVATE_DIR, '%s.key' % req_id),
            ])
        if certfile:
            files.append(certfile)
        if extra_files:
            files.extend(extra_files)
        if files:
            host.run_command(['rm', '-f'] + files, raiseonerr=False)

    def _cert_public_key_label(self, host, certfile):
        return host.run_command(
            'openssl x509 -in %s -noout -text | grep Public-Key' % certfile
        ).stdout_text

    def _cert_pubkey_sha256(self, host, certfile):
        """OpenSSL pubkey fingerprint (cryptography key_size is RSA-only)."""
        return host.run_command(
            'openssl x509 -in %s -noout -pubkey | openssl sha256' % certfile
        ).stdout_text.strip()

    def _keyfile_sha256(self, host, req_id):
        keyfile = os.path.join(paths.OPENSSL_PRIVATE_DIR, '%s.key' % req_id)
        return host.run_command(
            ['openssl', 'sha256', keyfile]
        ).stdout_text.strip()

    def _cert_serial(self, host, certfile):
        return host.run_command(
            ['openssl', 'x509', '-in', certfile, '-noout', '-serial']
        ).stdout_text.strip()

    def _getcert_rekey(self, host, req_id, keygen=None, new_id=None):
        cmd = ['getcert', 'rekey', '-i', req_id]
        if keygen:
            cmd.extend(['-G', keygen])
            if keygen.startswith('ML-DSA-'):
                cmd.extend(['-g', keygen.rsplit('-', 1)[-1]])
        if new_id:
            cmd.extend(['-I', new_id])
        result = host.run_command(cmd)
        wait_id = new_id or req_id
        assert tasks.wait_for_request(host, wait_id, 300) == 'MONITORING'
        return result

    def _getcert_resubmit(self, host, req_id):
        host.run_command(['getcert', 'resubmit', '-i', req_id])
        assert tasks.wait_for_request(host, req_id, 300) == 'MONITORING'

    def _import_short_lived_service_profile(self, profile_id, days=1):
        profile_file = '/tmp/%s.cfg' % profile_id
        tasks.kinit_admin(self.master)
        try:
            self.master.run_command([
                'ipa', 'certprofile-show', 'caIPAserviceCert',
                '--out', profile_file,
            ])
            self.master.run_command([
                'sed', '-i',
                '-e', 's/^profileId=.*/profileId=%s/' % profile_id,
                '-e',
                's/^policyset\\.serverCertSet\\.2\\.constraint\\.params'
                '\\.range=.*/policyset.serverCertSet.2.constraint.params'
                '.range=%d/' % (days + 1),
                '-e',
                's/^policyset\\.serverCertSet\\.2\\.default\\.params'
                '\\.range=.*/policyset.serverCertSet.2.default.params'
                '.range=%d/' % days,
                profile_file,
            ])
            import_cmd = [
                'ipa', 'certprofile-import', profile_id,
                '--file', profile_file,
                '--desc', 'Short-lived profile for PQC renewal tests',
                '--store', 'true',
            ]
            result = self.master.run_command(import_cmd, raiseonerr=False)
            if result.returncode != 0:
                assert 'already exists' in result.stderr_text, (
                    'certprofile-import failed: %s' % result.stderr_text)
                self.master.run_command([
                    'ipa', 'caacl-del-profile',
                    'hosts_services_caIPAserviceCert',
                    '--certprofiles', profile_id,
                ], raiseonerr=False)
                self.master.run_command(
                    ['ipa', 'certprofile-del', profile_id], raiseonerr=False)
                self.master.run_command(import_cmd)
            self.master.run_command([
                'ipa', 'caacl-add-profile',
                'hosts_services_caIPAserviceCert',
                '--certprofiles', profile_id,
            ], raiseonerr=False)
        finally:
            self.master.run_command(
                ['rm', '-f', profile_file], raiseonerr=False)
            tasks.kdestroy_all(self.master)

    def _cleanup_short_lived_service_profile(self, profile_id):
        tasks.kinit_admin(self.master)
        try:
            self.master.run_command([
                'ipa', 'caacl-del-profile',
                'hosts_services_caIPAserviceCert',
                '--certprofiles', profile_id,
            ], raiseonerr=False)
            self.master.run_command(
                ['ipa', 'certprofile-del', profile_id], raiseonerr=False)
        finally:
            tasks.kdestroy_all(self.master)

    def _simulate_cert_expiry(self, host, certfile, hours_before_expiry=2):
        """Set clock near cert notAfter; returns prior UTC time for restore.

        On failure after chronyd is stopped, restore the clock before
        re-raising so the shared master is not left skewed.
        """
        original = host.run_command(
            ['date', '-u', '+%Y-%m-%d %H:%M:%S']
        ).stdout_text.strip()
        try:
            host.run_command(
                ['systemctl', 'stop', 'chronyd'], raiseonerr=False
            )
            host.run_command(
                'end=$(openssl x509 -in %s -noout -enddate | cut -d= -f2); '
                'date -u -s "$(date -u -d "$end %d hours ago" '
                '"+%%Y-%%m-%%d %%H:%%M:%%S")"'
                % (certfile, hours_before_expiry)
            )
            host.run_command(['systemctl', 'restart', 'certmonger'])
        except Exception:
            self._restore_system_date(host, original)
            raise
        return original

    def _restore_system_date(self, host, original_date):
        host.run_command(['date', '-u', '-s', original_date], raiseonerr=False)
        host.run_command(['systemctl', 'start', 'chronyd'], raiseonerr=False)

    def _wait_for_cert_serial_change(self, host, req_id, certfile,
                                     old_serial, timeout=300):
        deadline = time.time() + timeout
        while time.time() < deadline:
            status = tasks.wait_for_request(host, req_id, 30)
            if status == 'MONITORING':
                new_serial = self._cert_serial(host, certfile)
                if new_serial != old_serial:
                    return new_serial
            time.sleep(5)
        raise AssertionError(
            'certmonger request %s did not renew within %ss '
            '(serial still %s)' % (req_id, timeout, old_serial)
        )


class TestInstallMasterClientMLDSA(PQCMasterClientInstallBase,
                                   PQCCertHelpers):
    """ML-DSA IPA service keys with default RSA CA.

    Inherits TestInstallMasterClient tests (via PQCMasterClientInstallBase)
    such as getcert profile listing, multiple user certificates, light-weight
    / sub-CA issuance, rekey, and certmonger tracking — exercised against an
    ML-DSA IPA service key install with an RSA CA. Skips -F CA-file and SAN
    ACI cases here; those run under TestInstallMasterClientMLDSACA.

    Adds ML-DSA-specific coverage: user certs from ML-DSA CSRs signed by the
    RSA CA, and certmonger host enrollment with an ML-DSA key.

    Configuration:
        ipa_key_type: 'mldsa' (default ML-DSA-65)
        ca_key_type: None (RSA CA)
    """

    ipa_key_type = 'mldsa'
    ca_key_type = None
    mldsa_cert_keygen = 'ML-DSA-65'

    # Skip inherited tests that aren't ML-DSA specific or are covered in
    # TestInstallMasterClientMLDSACA (which tests largest cert scenario)
    @pytest.mark.skip(reason="Not ML-DSA specific, covered in parent class")
    def test_certmonger_ipa_responder_jsonrpc(self):
        pass

    @pytest.mark.skip(reason="Large cert handling tested in MLDSA CA variant")
    def test_cacert_file_appear_with_option_F(self):
        pass

    @pytest.mark.skip(reason="SAN with ML-DSA tested in MLDSA CA variant")
    def test_ipa_getcert_san_aci(self):
        pass

    def test_user_cert_mldsa_csr_signed_by_rsa_ca(self):
        """ML-DSA user CSRs are signed by the default RSA CA."""
        self._issue_user_certs(
            'user-mldsa-rsa-ca',
            [('mldsa0', 'mldsa'), ('mldsa1', 'mldsa')],
        )

    def test_getcert_mldsa_key_signed_by_rsa_ca(self):
        """Host cert via ``caIPAserviceCert`` with ML-DSA key, RSA CA."""
        req_id = 'mldsa-host-rsa-ca'
        try:
            certfile = self._getcert_request_host_cert(
                self.master, req_id, keygen=self.mldsa_cert_keygen,
            )
            pk_out = self.master.run_command(
                'openssl x509 -in %s -noout -text | grep Public-Key' % certfile
            ).stdout_text
            assert self.mldsa_cert_keygen in pk_out
        finally:
            self._cleanup_getcert_request(self.master, req_id=req_id)


class TestInstallMasterClientMLDSACA(PQCMasterClientInstallBase,
                                     PQCCertHelpers):
    """ML-DSA IPA service keys and ML-DSA CA, plus rekey/resubmit/expiry tests.

    Inherits TestInstallMasterClient tests (via PQCMasterClientInstallBase)
    under a full ML-DSA deployment, and adds ML-DSA-specific issuance plus
    certmonger rekey/resubmit/expiry coverage.
    """

    ipa_key_type = 'mldsa'
    ca_key_type = 'mldsa'
    mldsa_cert_keygen = 'ML-DSA-65'

    # Skip protocol test - not ML-DSA specific
    @pytest.mark.skip(reason="Not ML-DSA specific, covered in parent class")
    def test_certmonger_ipa_responder_jsonrpc(self):
        pass

    def test_ca_signing_keys_are_mldsa(self):
        """Dogtag CA signing keys use ML-DSA."""
        result = self.master.run_command(
            'certutil -K -d %s -f %s | grep -c mldsa' % (
                paths.PKI_TOMCAT_ALIAS_DIR,
                paths.PKI_TOMCAT_ALIAS_PWDFILE_TXT,
            )
        )
        key_count = int(result.stdout_text.strip())
        assert key_count == 5, f"Expected 5 ML-DSA CA keys, found {key_count}"

    def test_user_cert_rsa_csr_signed_by_mldsa_ca(self):
        """RSA user CSRs are signed by an ML-DSA CA."""
        self._issue_user_certs(
            'user-rsa-mldsa-ca',
            [('rsa0', 'rsa'), ('rsa1', 'rsa')],
        )

    def test_user_cert_mldsa_csr_signed_by_mldsa_ca(self):
        """ML-DSA user CSRs are signed by an ML-DSA CA."""
        self._issue_user_certs(
            'user-mldsa-mldsa-ca',
            [('mldsa0', 'mldsa'), ('mldsa1', 'mldsa')],
        )

    def test_getcert_mldsa_key_signed_by_mldsa_ca(self):
        """Host cert with ML-DSA key via ML-DSA CA."""
        req_id = 'mldsa-host-mldsa-ca'
        try:
            certfile = self._getcert_request_host_cert(
                self.master, req_id, keygen=self.mldsa_cert_keygen,
            )
            pk_out = self.master.run_command(
                'openssl x509 -in %s -noout -text | grep Public-Key' % certfile
            ).stdout_text
            assert self.mldsa_cert_keygen in pk_out
        finally:
            self._cleanup_getcert_request(self.master, req_id=req_id)

    def test_getcert_rsa_key_signed_by_mldsa_ca(self):
        """Default RSA host key enrollment against an ML-DSA CA."""
        req_id = 'rsa-host-mldsa-ca'
        try:
            certfile = self._getcert_request_host_cert(self.master, req_id)
            pk_out = self.master.run_command(
                'openssl x509 -in %s -noout -text | grep Public-Key' % certfile
            ).stdout_text
            assert 'RSA Public-Key' in pk_out or '2048 bit' in pk_out, pk_out
        finally:
            self._cleanup_getcert_request(self.master, req_id=req_id)

    def test_getcert_mldsa_key_client_signed_by_mldsa_ca(self):
        """Client host cert with ML-DSA key via ML-DSA CA."""
        self._require_openssl_mldsa(self.clients[0])
        req_id = 'mldsa-client-mldsa-ca'
        host = self.clients[0]
        try:
            certfile = self._getcert_request_host_cert(
                host, req_id, keygen=self.mldsa_cert_keygen,
            )
            pk_out = host.run_command(
                'openssl x509 -in %s -noout -text | grep Public-Key' % certfile
            ).stdout_text
            assert self.mldsa_cert_keygen in pk_out
        finally:
            self._cleanup_getcert_request(host, req_id=req_id)

    def test_getcert_rekey_mldsa_same_size(self):
        """Rekey ML-DSA-65 → ML-DSA-65; pubkey must change."""
        req_id = 'mldsa-rekey-same'
        try:
            certfile = self._getcert_request_host_cert(
                self.master, req_id, keygen=self.mldsa_cert_keygen,
            )
            before_fp = self._cert_pubkey_sha256(self.master, certfile)
            assert self.mldsa_cert_keygen in self._cert_public_key_label(
                self.master, certfile
            )

            self._getcert_rekey(
                self.master, req_id, keygen=self.mldsa_cert_keygen,
            )

            after_fp = self._cert_pubkey_sha256(self.master, certfile)
            assert self.mldsa_cert_keygen in self._cert_public_key_label(
                self.master, certfile
            )
            assert before_fp != after_fp, (
                'rekey should generate a new key pair (pubkey unchanged)'
            )
        finally:
            self._cleanup_getcert_request(self.master, req_id=req_id)

    def test_getcert_rekey_mldsa_cross_size(self):
        """Rekey ML-DSA-65 → ML-DSA-87."""
        target = 'ML-DSA-87'
        self._require_openssl_mldsa(self.master, algorithm=target)
        req_id = 'mldsa-rekey-cross'
        try:
            certfile = self._getcert_request_host_cert(
                self.master, req_id, keygen=self.mldsa_cert_keygen,
            )
            before_fp = self._cert_pubkey_sha256(self.master, certfile)

            self._getcert_rekey(self.master, req_id, keygen=target)

            after_fp = self._cert_pubkey_sha256(self.master, certfile)
            assert target in self._cert_public_key_label(
                self.master, certfile
            )
            assert before_fp != after_fp
        finally:
            self._cleanup_getcert_request(self.master, req_id=req_id)

    def test_getcert_resubmit_mldsa_preserves_key(self):
        """Resubmit renews cert and keeps the ML-DSA key."""
        req_id = 'mldsa-resubmit-key'
        try:
            certfile = self._getcert_request_host_cert(
                self.master, req_id, keygen=self.mldsa_cert_keygen,
            )
            before_fp = self._cert_pubkey_sha256(self.master, certfile)
            before_key = self._keyfile_sha256(self.master, req_id)
            before_serial = self._cert_serial(self.master, certfile)

            self._getcert_resubmit(self.master, req_id)

            after_fp = self._cert_pubkey_sha256(self.master, certfile)
            after_key = self._keyfile_sha256(self.master, req_id)
            after_serial = self._cert_serial(self.master, certfile)
            assert self.mldsa_cert_keygen in self._cert_public_key_label(
                self.master, certfile
            )
            assert before_fp == after_fp, (
                'resubmit must preserve the existing ML-DSA public key'
            )
            assert before_key == after_key, (
                'resubmit must preserve the existing ML-DSA private key file'
            )
            assert before_serial != after_serial, (
                'resubmit should issue a new certificate (serial unchanged)'
            )
        finally:
            self._cleanup_getcert_request(self.master, req_id=req_id)

    def test_getcert_resubmit_mldsa_split_g_preserves_key(self):
        """Request with ``-G ML-DSA -g 65``; resubmit keeps the key."""
        req_id = 'mldsa-resubmit-Gg'
        try:
            certfile = self._getcert_request_host_cert(
                self.master, req_id, keygen='ML-DSA', key_size=65,
            )
            before_fp = self._cert_pubkey_sha256(self.master, certfile)
            before_key = self._keyfile_sha256(self.master, req_id)
            before_serial = self._cert_serial(self.master, certfile)
            assert self.mldsa_cert_keygen in self._cert_public_key_label(
                self.master, certfile
            )

            self._getcert_resubmit(self.master, req_id)

            assert before_fp == self._cert_pubkey_sha256(
                self.master, certfile
            )
            assert before_key == self._keyfile_sha256(self.master, req_id)
            assert before_serial != self._cert_serial(self.master, certfile)
        finally:
            self._cleanup_getcert_request(self.master, req_id=req_id)

    def test_getcert_rekey_mldsa_rejected_mismatch_preserves_key(self):
        """Rejected mismatched rekey must not corrupt later resubmit."""
        req_id = 'mldsa-rekey-bad-Gg'
        try:
            certfile = self._getcert_request_host_cert(
                self.master, req_id, keygen=self.mldsa_cert_keygen,
            )
            before_fp = self._cert_pubkey_sha256(self.master, certfile)
            before_key = self._keyfile_sha256(self.master, req_id)

            bad = self.master.run_command(
                ['getcert', 'rekey', '-i', req_id,
                 '-G', 'ML-DSA-44', '-g', '65'],
                raiseonerr=False,
            )
            err = '%s\n%s' % (bad.stdout_text, bad.stderr_text)
            assert 'Invalid key size' in err, err
            assert before_fp == self._cert_pubkey_sha256(
                self.master, certfile
            )
            assert before_key == self._keyfile_sha256(self.master, req_id)

            before_serial = self._cert_serial(self.master, certfile)
            self._getcert_resubmit(self.master, req_id)

            assert self.mldsa_cert_keygen in self._cert_public_key_label(
                self.master, certfile
            )
            assert before_fp == self._cert_pubkey_sha256(
                self.master, certfile
            )
            assert before_key == self._keyfile_sha256(self.master, req_id)
            assert before_serial != self._cert_serial(self.master, certfile)
        finally:
            self._cleanup_getcert_request(self.master, req_id=req_id)

    def test_getcert_rekey_mldsa_request_id(self):
        """Rename request id with rekey ``-I``."""
        req_id = 'mldsa-rekey-id'
        new_req_id = 'mldsa-rekey-id-new'
        try:
            self._getcert_request_host_cert(
                self.master, req_id, keygen=self.mldsa_cert_keygen,
            )
            result = self._getcert_rekey(
                self.master, req_id, new_id=new_req_id,
            )
            assert new_req_id in result.stdout_text

            result = self._getcert_rekey(
                self.master, new_req_id, new_id=req_id,
            )
            assert req_id in result.stdout_text
        finally:
            self._cleanup_getcert_request(self.master, req_id=req_id)
            self._cleanup_getcert_request(self.master, req_id=new_req_id)

    def test_getcert_mldsa_autorenew_on_expiry(self):
        """Near-expiry autorenew keeps the ML-DSA key (short-lived profile)."""
        profile = 'caIPAserviceCertPQCShort'
        req_id = 'mldsa-expiry-renew'
        restore = None
        try:
            self._import_short_lived_service_profile(profile, days=1)
            certfile = self._getcert_request_host_cert(
                self.master, req_id,
                keygen=self.mldsa_cert_keygen,
                profile=profile,
                auto_renew=False,
            )
            before_fp = self._cert_pubkey_sha256(self.master, certfile)
            before_serial = self._cert_serial(self.master, certfile)

            self.master.run_command([
                'getcert', 'start-tracking', '-i', req_id, '-r',
            ])
            restore = self._simulate_cert_expiry(
                self.master, certfile, hours_before_expiry=2,
            )
            self._wait_for_cert_serial_change(
                self.master, req_id, certfile, before_serial,
            )

            after_fp = self._cert_pubkey_sha256(self.master, certfile)
            assert self.mldsa_cert_keygen in self._cert_public_key_label(
                self.master, certfile
            )
            assert before_fp == after_fp, (
                'autorenew on expiry must preserve the ML-DSA public key'
            )
        finally:
            if restore is not None:
                self._restore_system_date(self.master, restore)
            self._cleanup_getcert_request(self.master, req_id=req_id)
            self._cleanup_short_lived_service_profile(profile)


class PQCEnrollmentInstall(IntegrationTest, PQCCertHelpers):
    """PQC install for master + replica (enrollment-focused topology)."""

    num_replicas = 1
    master_with_dns = True
    ipa_key_type = None
    ca_key_type = None
    mldsa_cert_keygen = 'ML-DSA-65'
    # Prefix for certmonger request IDs in enrollment tests
    enroll_req_id_prefix = 'pqc-mldsa-enroll'
    # Stem prefix for ipa cert-request enrollment tests
    ipa_cert_request_stem_prefix = 'pqc-ipa-cr'

    @classmethod
    def install(cls, mh):
        extra_args = []
        if cls.ipa_key_type:
            extra_args.extend(['--key-type-size', cls.ipa_key_type])
        if cls.ca_key_type:
            extra_args.extend(['--ca-key-type', cls.ca_key_type])
        tasks.install_master(
            cls.master, setup_dns=True,
            extra_args=extra_args
        )
        tasks.add_a_records_for_hosts_in_master_domain(cls.master)
        tasks.install_replica(
            cls.master, cls.replicas[0],
            setup_ca=True,
        )

    def _host_for_enroll_role(self, host_role):
        if host_role == 'master':
            return self.master
        if host_role == 'replica':
            return self.replicas[0]
        raise ValueError('Unknown host role: %s' % host_role)

    def _request_mldsa_caIPAservice_cert(self, host, req_id):
        """Issue a host cert via Dogtag profile ``caIPAserviceCert``."""
        certfile = os.path.join(paths.OPENSSL_CERTS_DIR, '%s.pem' % req_id)
        keyfile = os.path.join(paths.OPENSSL_PRIVATE_DIR, '%s.key' % req_id)
        hostname = host.hostname
        host.run_command(['rm', '-f', certfile, keyfile], raiseonerr=False)
        cmd_arg = [
            'getcert', 'request', '-c', 'ipa', '-I', req_id,
            '-k', keyfile, '-f', certfile,
            '-D', hostname, '-K', 'host/%s' % hostname,
            '-N', 'CN={}'.format(hostname),
            '-U', 'id-kp-clientAuth', '-T', 'caIPAserviceCert',
            '-G', self.mldsa_cert_keygen,
        ]
        result = host.run_command(cmd_arg)
        assert (
            'New signing request "%s" added.\n' % req_id in result.stdout_text
        )
        status = tasks.wait_for_request(host, req_id, 300)
        assert status == 'MONITORING', (
            'certmonger request %s is in state %s' % (req_id, status)
        )
        list_out = host.run_command(
            ['getcert', 'list', '-i', req_id]
        ).stdout_text
        assert 'profile: caIPAserviceCert' in list_out
        pk_out = host.run_command(
            'openssl x509 -in %s -noout -text | grep Public-Key' % certfile
        ).stdout_text
        assert self.mldsa_cert_keygen in pk_out

    def _request_mldsa_via_ipa_cert_request(self, host, stem, service_suffix):
        """Issue a cert with ``ipa cert-request`` (PKCS#10 CSR)."""
        csr = os.path.join(paths.OPENSSL_CERTS_DIR, '%s.csr' % stem)
        key = os.path.join(paths.OPENSSL_PRIVATE_DIR, '%s.key' % stem)
        cert = os.path.join(paths.OPENSSL_CERTS_DIR, '%s.crt' % stem)
        algo = self.mldsa_cert_keygen
        principal = 'mldsaenr{}/{}'.format(service_suffix, host.hostname)

        host.run_command(['rm', '-f', csr, key, cert], raiseonerr=False)
        gen = host.run_command(
            ['openssl', 'genpkey', '-algorithm', algo, '-out', key],
            raiseonerr=False,
        )
        if gen.returncode != 0:
            host.run_command(['rm', '-f', key], raiseonerr=False)
            pytest.skip(
                'OpenSSL on %s cannot generate %s keys (need OpenSSL with '
                'ML-DSA support).' % (host.hostname, algo)
            )
        cn = host.hostname
        try:
            host.run_command([
                'openssl', 'req', '-new', '-key', key, '-out', csr,
                '-subj', '/CN={}'.format(cn),
            ])
            tasks.kinit_admin(host)
            try:
                host.run_command([
                    'ipa', 'cert-request', '--add', '--principal', principal,
                    '--certificate-out', cert, '--profile-id',
                    'caIPAserviceCert', csr,
                ])
            finally:
                tasks.kdestroy_all(host)

            pk_out = host.run_command(
                'openssl x509 -in %s -noout -text | grep Public-Key' % cert
            ).stdout_text
            assert algo in pk_out
        finally:
            host.run_command(
                ['ipa', 'service-del', principal], raiseonerr=False)
            host.run_command(['rm', '-f', csr, key, cert], raiseonerr=False)

    @pytest.mark.parametrize('host_role', ['master', 'replica'])
    def test_getcert_enroll_caIPAserviceCert_mldsa_key(self, host_role):
        """Certmonger caIPAserviceCert enrollment with an ML-DSA key."""
        host = self._host_for_enroll_role(host_role)
        req_id = '%s-%s' % (self.enroll_req_id_prefix, host_role)
        try:
            self._request_mldsa_caIPAservice_cert(host, req_id)
        finally:
            self._cleanup_getcert_request(host, req_id=req_id)

    def test_ipa_cert_request_mldsa_caIPAservice_profile_master(self):
        """ipa cert-request with ML-DSA CSR against caIPAserviceCert."""
        suffix = ''.join(
            random.choice(string.ascii_lowercase) for _ in range(8)
        )
        stem = '%s-%s' % (self.ipa_cert_request_stem_prefix, suffix)
        self._request_mldsa_via_ipa_cert_request(self.master, stem, suffix)


class TestPQCCertEnrollmentIPACerts(PQCEnrollmentInstall):
    """Certmonger enrollment with ML-DSA service keys (RSA CA)."""

    ipa_key_type = 'mldsa'
    ca_key_type = None
    mldsa_cert_keygen = 'ML-DSA-65'
    enroll_req_id_prefix = 'pqc-mldsa-enroll'
    ipa_cert_request_stem_prefix = 'pqc-ipa-cr'


class TestPQCCertEnrollmentCACerts(PQCEnrollmentInstall):
    """Enrollment when both IPA service keys and the CA use ML-DSA."""

    ipa_key_type = 'mldsa:44'
    ca_key_type = 'mldsa'
    mldsa_cert_keygen = 'ML-DSA-44'
    enroll_req_id_prefix = 'pqc-mldsa44-enroll'
    ipa_cert_request_stem_prefix = 'pqc-ipa-cr44'
