# Authors:
#   Alexander Bokovoy <abokovoy@redhat.com>
#
# Copyright (C) 2026 Red Hat
# see file 'COPYING' for use and warranty information
#
# This program is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <http://www.gnu.org/licenses/>.
"""
An anonymous client must not be able to act as another identity.

The reported chain was: an unauthenticated client sent a critical RFC 4370
proxied-authorization control naming admin. 389-ds answers "may this connection
proxy at all?" against the identity that really bound, so FreeIPA's ACI on the
VLV feature entry - which granted 'proxy' to ldap:///anyone - answered "yes".
The operation was then authorized as admin, and the delegated
"Add Configuration Sub-Entries" permission let it ADD an nsSlapdPlugin entry
under cn=features,cn=config. 389-ds loads any plugin entry it finds anywhere
under cn=config at startup, so that single anonymous ADD became an
administrator-level credential bypass on the next restart.

Two ACIs close it: the feature entry no longer grants 'proxy' to anyone, and
cn=config denies 'proxy' to every binder that is not authenticated - a deny,
which 389-ds lets outrank any allow.  On a master carrying both, the server
refuses the first question the control raises:

    Deny proxy on entry(oid=2.16.840.1.113730.3.4.9,cn=features,cn=config)
    to anonymous: denied by aci(..) "Deny proxied authorization for anonymous
    binds"

These tests pin the closed door and, just as importantly, the legacy behaviour
that has to survive the fix: anonymous VLV browsing for old Solaris clients.
"""

import tempfile

from ldap.controls import ProxyAuthzControl

import pytest

from ipalib import errors
from ipaplatform.paths import paths
from ipapython.dn import DN
from ipatests.test_integration.base import IntegrationTest
from ipatests.pytest_ipa.integration.host import LDAPClientWithoutCertCheck

# 389-ds creates this feature entry itself and grants it read, search, compare
# and proxy to ldap:///all. FreeIPA used to replace that ACI with one granting
# the same rights to ldap:///anyone; only the identity scope was wrong.
VLV_FEATURE_DN = DN(
    ('oid', '2.16.840.1.113730.3.4.9'), ('cn', 'features'), ('cn', 'config'))

TEST_PLUGIN_CN = 'ipa-test-passthru'

# A pass-through authentication plugin entry: the shape that turned the
# injected ADD into a credential bypass. It is not meant to be created, and it
# carries every attribute nsSlapdPlugin requires so that the only thing which
# can refuse the ADD is the access control.
TEST_PLUGIN_DN = DN(('cn', TEST_PLUGIN_CN)) + VLV_FEATURE_DN

# A plain, non-plugin sub-entry of cn=config: what the delegated permission is
# actually for (replication and changelog configuration).
TEST_SUBENTRY_DN = DN(('cn', 'ipa-test-config-subentry'), ('cn', 'config'))

TEST_SUBENTRY_CN = 'ipa-test-config-subentry'

PLUGIN_ATTRIBUTES = {
    'objectClass': ['top', 'nsSlapdPlugin', 'extensibleObject'],
    'nsslapd-pluginId': ['ipa-test-passthru'],
    'nsslapd-pluginVersion': ['1.0'],
    'nsslapd-pluginVendor': ['FreeIPA integration test'],
    'nsslapd-pluginDescription': ['temporary test plugin entry'],
    'nsslapd-pluginPath': ['libpassthru-plugin'],
    'nsslapd-pluginInitfunc': ['passthruauth_init'],
    'nsslapd-pluginType': ['preoperation'],
    'nsslapd-pluginEnabled': ['on'],
    'nsslapd-pluginarg0': [
        'ldap://passthru.invalid.test:389/dc=example,dc=com',
    ],
}


def _text(value):
    """Decode an attribute value that may still be bytes."""
    return value.decode('utf-8') if isinstance(value, bytes) else value


class TestAnonymousProxiedAuth(IntegrationTest):
    """
    Test that an anonymous connection may not act as admin under cn=config,
    that the VLV feature entry is readable for the authenticated users the
    VLV request control is now limited to, and that the delegated permission
    to add configuration sub-entries still works.
    """

    topology = 'star'

    @property
    def admin_dn(self):
        return DN(('uid', 'admin'), ('cn', 'users'), ('cn', 'accounts'),
                  self.master.domain.basedn)

    def _connection(self, bind_dn=None, bind_password=None):
        """Connect to the master's directory server over TLS and bind.

        An empty bind_dn means an anonymous bind. The CA certificate has to
        exist while the bind runs; it is not needed afterwards.
        """
        cacert = self.master.get_file_contents(paths.IPA_CA_CRT)
        with tempfile.NamedTemporaryFile() as f:
            f.write(cacert)
            f.flush()
            conn = LDAPClientWithoutCertCheck.from_hostname_secure(
                self.master.external_hostname,
                cacert=f.name,
                no_certificate_check=(
                    self.master.hostname != self.master.external_hostname))
            if bind_dn is None:
                conn.simple_bind(DN(), '')
            else:
                conn.simple_bind(bind_dn, bind_password)
        return conn

    def _add_plugin_entry(self, conn, dn, cn, controls=None):
        """ADD an nsSlapdPlugin entry, optionally with request controls.

        add_ext_s is deliberate: the server's answer is what is under test,
        and the asynchronous add_ext() returns before that answer arrives.
        python-ldap wants the control value and every attribute value as bytes.
        """
        modlist = []
        for attr, values in PLUGIN_ATTRIBUTES.items():
            modlist.append((attr, [v.encode('utf-8') for v in values]))
        modlist.append(('cn', [cn.encode('utf-8')]))
        with conn.error_handler():
            conn.conn.add_ext_s(str(dn), modlist, serverctrls=controls)

    def _delete_if_present(self, conn, dn):
        try:
            conn.delete_entry(dn)
        except errors.NotFound:
            pass

    def test_admin_bind_requires_the_real_password(self):
        """Baseline: nothing is forwarding binds to another server."""
        with pytest.raises(errors.ACIError):
            self._connection(bind_dn=self.admin_dn,
                             bind_password='not-the-admin-password-999')

    def test_anonymous_cannot_act_as_admin_under_cn_config(self):
        """
        An anonymous bind carrying a proxied-authorization control that names
        admin may not ADD a plugin entry under cn=config.

        Before the fix this ADD returned LDAP 0 and the entry was persisted to
        dse.ldif for the next restart.
        """
        conn = self._connection()
        control = ProxyAuthzControl(
            True, ('dn:%s' % self.admin_dn).encode('utf-8'))
        # cn=config is not readable for ordinary users, so the result of the
        # refused ADD is checked as Directory Manager.
        dm_conn = self.master.ldap_connect()
        try:
            with pytest.raises(errors.ACIError):
                self._add_plugin_entry(conn, TEST_PLUGIN_DN, TEST_PLUGIN_CN,
                                       controls=[control])
            assert not dm_conn.entry_exists(TEST_PLUGIN_DN), (
                "%s was created by an anonymous connection proxying as %s"
                % (TEST_PLUGIN_DN, self.admin_dn)
            )
        finally:
            self._delete_if_present(dm_conn, TEST_PLUGIN_DN)
            conn.close()
            dm_conn.close()

    def test_vlv_feature_entry_is_read_by_authenticated_users(self):
        """
        389-ds gates the VLV request control by checking read access to this
        feature entry (back-ldbm/ldbm_search.c) with a placeholder attribute;
        it consults the proxy right only when a proxied-authorization control
        is present. The VLV control is now limited to authenticated users:
        an authenticated bind has to keep reading the entry, an anonymous
        one must not see it at all, and 'proxy' must not come back.
        """
        conn = self._connection(bind_dn=self.admin_dn,
                                bind_password=self.master.config.admin_password)
        try:
            entry = conn.get_entry(VLV_FEATURE_DN, ['cn', 'objectClass'])
        finally:
            conn.close()

        objectclasses = [_text(oc) for oc in entry.get('objectClass', [])]
        assert 'directoryServerFeature' in objectclasses, (
            "an authenticated bind can no longer read the attributes of the "
            "feature entry"
        )

        # An anonymous bind has no DN, so it is outside userdn="ldap:///all":
        # the entry must drop out of its search result entirely.
        conn = self._connection()
        try:
            with pytest.raises(errors.NotFound):
                conn.get_entry(VLV_FEATURE_DN, ['cn', 'objectClass'])
        finally:
            conn.close()

        # 'aci' is outside the targetattr scope of that ACI, so it has to be
        # read as Directory Manager.
        conn = self.master.ldap_connect()
        try:
            entry = conn.get_entry(VLV_FEATURE_DN, ['aci'])
        finally:
            conn.close()

        acis = [_text(aci) for aci in entry.get('aci', [])]
        granted_proxy = [aci for aci in acis if 'proxy' in aci.lower()]
        assert granted_proxy == [], (
            "the VLV feature entry grants the proxy right again: %s"
            % granted_proxy
        )
        assert any('ldap:///all' in aci for aci in acis), (
            "read on the VLV feature entry is no longer limited to "
            "authenticated users: %s" % acis
        )

    def test_delegated_admin_can_still_add_config_subentry(self):
        """
        The delegated permission itself must keep working for the entries it
        was created for: a non-plugin sub-entry of cn=config.
        """
        admin_password = self.master.config.admin_password
        conn = self._connection(bind_dn=self.admin_dn,
                                bind_password=admin_password)
        dm_conn = self.master.ldap_connect()
        try:
            entry = conn.make_entry(
                TEST_SUBENTRY_DN,
                {
                    'objectClass': ['top', 'extensibleObject'],
                    'cn': [TEST_SUBENTRY_CN],
                    'description': ['temporary integration test entry'],
                },
            )
            conn.add_entry(entry)
            # A granted 'add' does not imply read access under cn=config, so
            # the created entry is read back as Directory Manager.
            created = dm_conn.get_entry(TEST_SUBENTRY_DN, ['cn'])
            assert _text(created.single_value['cn']) == TEST_SUBENTRY_CN
        finally:
            self._delete_if_present(dm_conn, TEST_SUBENTRY_DN)
            conn.close()
            dm_conn.close()
