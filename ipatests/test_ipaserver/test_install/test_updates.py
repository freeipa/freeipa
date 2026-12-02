#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""
Test the shipped ACI hardening in install/updates without a directory server.

install/updates/*.update files are applied by ipa-server-install
(server/install.py calls ds.apply_updates()) and again by every
ipa-server-upgrade (upgradeinstance.py walks the whole updates directory), so
two mistakes in one of those files stay invisible until a server is installed:
a directive that does not parse, and a file that is not in the shipped set.
Both are checked here against a stub entry, with no directory server involved.
"""

import os

import pytest

from ipalib import api

if not api.isdone('bootstrap'):
    # ipatests/conftest.py normally does this before a test module is
    # imported; keep the module usable on its own too.
    api.bootstrap(context='cli', in_server=False, fallback=False,
                  in_tree=True, domain='ipa.test', server='master.ipa.test')

from ipalib.aci import ACI
from ipaplatform.paths import paths
from ipapython.dn import DN
from ipaserver.install import ldapupdate

SOURCE_UPDATES = os.path.normpath(os.path.join(
    os.path.dirname(__file__), '..', '..', '..', 'install', 'updates'))

UPDATE_FILE = '21-deny-krb-principal-creation.update'

SOURCE_SHARE = os.path.normpath(os.path.join(
    os.path.dirname(__file__), '..', '..', '..', 'install', 'share'))

DNS_LDIF = 'dns.ldif'

BASEDN = 'dc=ipa,dc=test'
SUFFIX = DN(('dc', 'ipa'), ('dc', 'test'))
FQDN = 'master.ipa.test'

# The entries the hardening is written on and the ACI name each one carries.
# A rule written on the wrong entry hardens nothing, so the DN is part of the
# assertion and not just the ACI text.  The value rule is written on the suffix
# because a principal may be created in any container under it.
EXPECTED_RULES = {
    DN(('cn', 'dns')) + SUFFIX:
        'Deny Kerberos principals in DNS containers',
    DN(('cn', 'custodia'), ('cn', 'ipa'), ('cn', 'etc')) + SUFFIX:
        'Deny Kerberos principals in Custodia containers',
    DN(('cn', 'ca_renewal'), ('cn', 'ipa'), ('cn', 'etc')) + SUFFIX:
        'Deny Kerberos principals in the CA renewal container',
    SUFFIX:
        'Kerberos principals may not be created with delegation flags',
}

# A container rule must not create its container.  ldapupdate builds a missing
# entry from the update alone, and an entry holding nothing but an aci fails
# schema checking ("Add failure missing required attribute objectclass"), so
# the rule is silently lost.  cn=dns is created after the updates run and
# cn=ca_renewal only where a CA was installed; addifexist: skips them instead
# of failing, which is what install/updates/40-dns.update does for cn=dns.
# The suffix always exists, and its rule has to be applied, so it stays add:.
EXPECTED_ACTIONS = {
    DN(('cn', 'dns')) + SUFFIX: 'addifexist',
    DN(('cn', 'custodia'), ('cn', 'ipa'), ('cn', 'etc')) + SUFFIX:
        'addifexist',
    DN(('cn', 'ca_renewal'), ('cn', 'ipa'), ('cn', 'etc')) + SUFFIX:
        'addifexist',
    SUFFIX: 'add',
}

# The grant the first rule is placed next to: install/share/dns.ldif writes it
# into cn=dns at install time.  The hardening has to coexist with it.
DNS_ZONE_ADD_ACI = (
    '(target = "ldap:///idnsname=*,cn=dns,%s")'
    '(version 3.0;acl "Add DNS entries in a zone";'
    'allow (add) userattr = "parent[1].managedby#GROUPDN";)' % BASEDN
)


def updates_dir():
    """Directory holding the shipped update files, source tree or installed."""
    for candidate in (SOURCE_UPDATES, paths.UPDATES_DIR):
        if os.path.isfile(os.path.join(candidate, UPDATE_FILE)):
            return candidate
    return None


def dns_ldif_path():
    """install/share/dns.ldif, source tree or installed."""
    for candidate in (SOURCE_SHARE, os.path.dirname(paths.UPDATES_DIR)):
        if os.path.isfile(os.path.join(candidate, DNS_LDIF)):
            return os.path.join(candidate, DNS_LDIF)
    return None


class StubEntry:
    """Just enough of an entry for LDAPUpdate._apply_update_disposition()."""

    def __init__(self, dn, attrs=None):
        self.dn = dn
        self.raw = {key: list(values) for key, values in (attrs or {}).items()}

    def get(self, attr):
        return self.raw.get(attr.lower(), [])


def parse_update_file(name):
    """Parse an update file the way the installer and the upgrader do."""
    sub_dict = ldapupdate.get_sub_dict(
        realm='IPA.TEST', domain='ipa.test', suffix=BASEDN, fqdn=FQDN,
        idstart=1000, idmax=200000)
    sub_dict.update(DOMAIN_LEVEL=1, SERVERID=1, PASSWORD='***',
                    RANDOM_PASSWORD='***', USER='dirsrv', GROUP='dirsrv',
                    SERVER_ROOT='/usr')

    # LDAPUpdate.__init__ opens a directory connection; parsing needs the
    # substitution dictionary only.
    updater = object.__new__(ldapupdate.LDAPUpdate)
    updater.sub_dict = sub_dict

    path = os.path.join(updates_dir(), name)
    with open(path, encoding='utf-8') as handle:
        lines = handle.readlines()
    return updater, updater.parse_update_file(name, lines, [])


def stored_acis(entry):
    return [value.decode('utf-8') for value in entry.raw.get('aci', [])]


@pytest.mark.tier0
class TestKrbPrincipalCreationHardening:
    """
    The update file that keeps Kerberos principal creation inside the
    containers FreeIPA manages is shipped, parses, and applies exactly once.
    """

    @pytest.fixture(autouse=True)
    def skip_without_update_files(self):
        if updates_dir() is None:
            pytest.skip('install/updates is not available')

    def test_file_is_in_the_shipped_set(self):
        """An update file that is not in app_DATA is never installed."""
        filename = os.path.join(SOURCE_UPDATES, 'Makefile.am')
        if not os.path.isfile(filename):
            pytest.skip('install/updates/Makefile.am is not available')

        with open(filename, encoding='utf-8') as handle:
            shipped = handle.read()
        assert UPDATE_FILE in shipped, (
            '%s is not listed in install/updates/Makefile.am' % UPDATE_FILE)

    def test_rules_parse_as_absolute_denies(self):
        """Each rule is a deny, which 389-ds lets outrank the existing allows.

        targetattr cannot scope the ADD right in 389-ds
        (ACL_RIGHTS_TARGETATTR_NOT_NEEDED in the acl plugin), so the shape of
        the entry that may be created has to be expressed as a filter on it.
        """
        (_x, updates) = parse_update_file(UPDATE_FILE)

        rules = {}
        for update in updates:
            for change in update['updates']:
                assert change['action'] == EXPECTED_ACTIONS[update['dn']], (
                    '%s is applied with %s, expected %s'
                    % (update['dn'], change['action'],
                       EXPECTED_ACTIONS[update['dn']]))
                assert change['attr'] == 'aci'
                aci = ACI(change['value'].decode('utf-8'))
                assert aci.action == 'deny', aci.name
                assert aci.absolute, '%s is not an absolute deny' % aci.name
                assert aci.permissions == ['add'], aci.name
                assert 'targetfilter' in aci.target, aci.name
                assert aci.target['targetfilter']['expression'], aci.name
                rules[update['dn']] = aci.name

        assert rules == EXPECTED_RULES

    def test_dns_container_rule_is_shipped_with_the_dns_container(self):
        """install/share/dns.ldif has to carry the rule for fresh installs.

        The update file applies the rule to a container that already exists,
        and cn=dns does not: ipaserver/install/bindinstance.py creates it from
        install/share/dns.ldif after the updates have been applied.  Without
        the copy in that file a freshly installed master would have no rule on
        its DNS containers at all.
        """
        path = dns_ldif_path()
        if path is None:
            pytest.skip('%s is not available' % DNS_LDIF)

        with open(path, encoding='utf-8') as handle:
            text = handle.read()

        acis = []
        for block in text.split('\n\n'):
            if not any(line.lower().startswith('dn: cn=dns,')
                       for line in block.splitlines()):
                continue
            for line in block.splitlines():
                if line.lower().startswith('aci:'):
                    acis.append(ACI(line[len('aci:'):].strip()))

        hardening = [aci for aci in acis
                     if aci.name == EXPECTED_RULES[DN(('cn', 'dns')) + SUFFIX]]
        assert len(hardening) == 1, (
            '%s does not carry exactly one hardening ACI on cn=dns' % DNS_LDIF)
        assert hardening[0].action == 'deny' and hardening[0].absolute
        assert hardening[0].permissions == ['add']
        assert hardening[0].target['targetfilter']['expression']

        # The zone grant the hardening is placed next to is still there.
        assert any(aci.name == 'Add DNS entries in a zone' for aci in acis), (
            '%s lost the grant that lets a zone manage its own entries'
            % DNS_LDIF)

    def test_rules_apply_once_and_keep_existing_grants(self):
        """Two runs must write each ACI once, the second one nothing, and the
        grant the hardening is placed next to has to survive both.

        ipa-server-upgrade re-applies every update file, and each run fetches
        the entry again before changing it.  LDAPEntry.generate_modlist()
        compares the changed entry with the values it was fetched with and
        sends only values that are not already there, so a run after a run has
        to send nothing at all.  addifexist: appends without looking, so this
        is the comparison that keeps it from duplicating an ACI on every
        upgrade.
        """
        updater, updates = parse_update_file(UPDATE_FILE)

        dns_dn = DN(('cn', 'dns')) + SUFFIX
        entries = {}
        for update in updates:
            # ldapupdate decides whether an entry exists by looking for an
            # objectClass; these stubs are the containers as an installed
            # master holds them.
            attrs = {'objectclass': [b'top', b'nsContainer']}
            if update['dn'] == dns_dn:
                attrs['aci'] = [DNS_ZONE_ADD_ACI.encode('utf-8')]
            entries[update['dn']] = StubEntry(update['dn'], attrs)

        def run_once():
            """One upgrade run: apply the file and return what the server
            would be asked to add, which is what generate_modlist() sends."""
            written = {}
            for update in updates:
                entry = entries[update['dn']]
                before = list(entry.raw.get('aci', []))
                updater._apply_update_disposition(update['updates'], entry)
                added = [value for value in entry.raw.get('aci', [])
                         if value not in before]
                written[update['dn']] = added
                entry.raw['aci'] = before + added
            return written

        first = run_once()
        second = run_once()

        for update in updates:
            dn = update['dn']
            names = [ACI(value.decode('utf-8')).name for value in first[dn]]
            assert names.count(EXPECTED_RULES[dn]) == 1, (
                '%s wrote %d copies of the hardening ACI on %s'
                % (UPDATE_FILE, names.count(EXPECTED_RULES[dn]), dn))
            assert second[dn] == [], (
                'a second run of %s re-wrote %s on %s'
                % (UPDATE_FILE, second[dn], dn))

        assert DNS_ZONE_ADD_ACI in stored_acis(entries[dns_dn]), (
            'the hardening removed the DNS zone add grant')

    def test_container_rules_skip_a_container_that_is_not_there(self):
        """A container that does not exist must be left alone, not created.

        cn=dns is created after the updates run and cn=ca_renewal only where a
        CA was installed.  With add:, ldapupdate would build the entry from the
        update alone and the server would reject it for a missing objectclass,
        which is what happened when this file first shipped: the rule was
        reported as an error and never landed.
        """
        updater, updates = parse_update_file(UPDATE_FILE)

        entries = {update['dn']: StubEntry(update['dn']) for update in updates}
        for update in updates:
            updater._apply_update_disposition(
                update['updates'], entries[update['dn']])

        for update in updates:
            dn = update['dn']
            values = stored_acis(entries[dn])
            if EXPECTED_ACTIONS[dn] == 'addifexist':
                assert values == [], (
                    '%s tried to create the missing container %s'
                    % (UPDATE_FILE, dn))
            else:
                assert EXPECTED_RULES[dn] in [
                    ACI(value).name for value in values], (
                    '%s did not apply its rule to the suffix', UPDATE_FILE)
