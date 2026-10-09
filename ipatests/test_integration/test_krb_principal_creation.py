#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""
Creating a Kerberos principal is a delegation decision.

ipa-kdb looks a principal up with a subtree search rooted at the realm suffix
and filters only on the Kerberos object classes, and the principal name
uniqueness plugin covers the whole suffix, so a principal created in any
container is active and unique everywhere.  Nothing marks an ordinary service
principal as unsuitable for delegation either: ipa-kdb answers the KDC's
delegation questions for general constrained delegation and for resource-based
constrained delegation only.  A service principal a user authenticates to can
therefore be handed that user's forwardable ticket-granting ticket and keep
it - ticket harvesting - and all an attacker needs in order to become that
service is an 'add' right somewhere in the directory.

install/updates/21-deny-krb-principal-creation.update closes two shapes of that
reach: a Kerberos principal may not be created outside the containers FreeIPA
manages, and no principal may be created carrying a delegation flag at all -
the flag has to be granted afterwards, to an entry that already exists, which
needs the write right on it.  These tests pin both, and pin the legitimate
paths that have to survive: DNS records, the CA renewal container, a host
registering its own service, and a service made trusted for delegation by
modification.
"""

import tempfile

import pytest

from ipalib import errors
from ipaplatform.paths import paths
from ipapython.dn import DN
from ipatests.pytest_ipa.integration import tasks
from ipatests.pytest_ipa.integration.host import LDAPClientWithoutCertCheck
from ipatests.test_integration.base import IntegrationTest

# The object classes ipa-kdb accepts in its principal lookup:
# PRINC_SEARCH_FILTER_EXTRA in daemons/ipa-kdb/ipa_kdb_principals.c.  An entry
# carrying one of them is a principal, whatever container it sits in.
PRINCIPAL_OBJECT_CLASSES = ['top', 'krbPrincipal', 'krbPrincipalAux']

# The same shape with a structural class that allows a cn RDN, for containers
# whose grants point at cn= entries.  krbPrincipalAux is what the KDC and the
# deny rules match on; krbPrincipal would be a second structural class next
# to it, which the schema forbids.
AUX_PRINCIPAL_OBJECT_CLASSES = ['top', 'nsContainer', 'krbPrincipalAux']

# A principal shape that is also valid inside a DNS container: idnsRecord is
# the structural class the container's own entries use (MUST idnsName), and
# krbPrincipalAux is the auxiliary class that makes the entry a principal to
# the KDC.  krbPrincipal cannot be used here - two structural classes in one
# entry is a schema violation, and 389-ds checks the schema before it asks the
# ACL plugin.
DNS_PRINCIPAL_OBJECT_CLASSES = ['idnsRecord', 'krbPrincipalAux']

# krbPrincipalName is unique across the whole suffix
# (install/share/unique-attributes.ldif), so every probe names its own
# principal.
TEST_DNS_CN = 'test-dns-principal'
TEST_DNS_RECORD = 'test-delegation-probe'
TEST_RENEWAL_CN = 'test-renewal-principal'
TEST_RENEWAL_CONTAINER = 'test-renewal-container'
# The services are all for the master's own host: that computer account is the
# identity the "Hosts can add own services" grant is written for, its keytab is
# already in /etc/krb5.keytab, and ipa service-add needs a host that exists and
# resolves.
TEST_HOST_SERVICE = 'test-host-selfservice'
TEST_ADMIN_SERVICE = 'test-admin-service'
TEST_API_SERVICE = 'test-api-service'
TEST_MOD_SERVICE = 'test-mod-service'

TEST_LDIF = '/tmp/test-krb-principal-creation.ldif'

# KRB5_KDB_REQUIRES_PRE_AUTH is the base update_krbticketflags() combines the
# options with, and KRB5_KDB_OK_AS_DELEGATE is the bit that makes a principal
# trusted for delegation.  krbTicketFlags is only written when one of the
# options is given, so these are the two shapes a created principal can have.
TICKET_FLAGS_PLAIN = 128
TICKET_FLAGS_DELEGATION = 128 | 0x100000


class TestKrbPrincipalCreation(IntegrationTest):
    """
    Test that a Kerberos principal cannot be created outside the containers
    FreeIPA manages, that no principal may be created carrying a delegation
    flag, and that the ordinary DNS, CA renewal, host self-service and
    service-mod paths keep working.
    """

    topology = 'star'

    @property
    def admin_dn(self):
        return DN(('uid', 'admin'), ('cn', 'users'), ('cn', 'accounts'),
                  self.master.domain.basedn)

    @property
    def realm(self):
        return self.master.domain.realm

    def _host_principal(self, fqdn):
        return 'host/%s@%s' % (fqdn, self.realm)

    def _service_dn(self, service):
        return DN(('krbprincipalname', service), ('cn', 'services'),
                  ('cn', 'accounts'), self.master.domain.basedn)

    def _service_attributes(self, service, ticket_flags):
        """An entry for a service, written over LDAP the way the plugins do.

        This is the shape ipa service-add produces, so that the rule is tested
        against what FreeIPA itself would write.

        ipaUniqueID is not written: the IPA UUID plugin generates it on ADD
        (install/share/uuid.ldif, ipaUuidEnforce: TRUE), and a binder that is
        not Directory Manager is refused when it supplies a value of its own
        ("Only the Directory Manager can set arbitrary values for
        ipaUniqueID").
        """
        return {
            'objectClass': ['top', 'krbPrincipal', 'krbPrincipalAux',
                            'krbTicketPolicyAux', 'ipaObject', 'ipaService'],
            'krbPrincipalName': [service],
            'krbTicketFlags': [str(ticket_flags)],
        }

    def _connection(self, bind_dn, bind_password):
        """Bind to the master's directory server over TLS as a real user.

        Directory Manager cannot be used here: 389-ds skips access control
        evaluation for it entirely, so a deny ACI cannot be observed.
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
            conn.simple_bind(bind_dn, bind_password)
        return conn

    def _add_as_user(self, conn, dn, attributes):
        """ADD an entry over an already bound connection.

        add_ext_s, not add_ext: the server's answer is what is under test, and
        the asynchronous call returns before that answer arrives.
        """
        modlist = [(attr, [value.encode('utf-8') for value in values])
                   for attr, values in attributes.items()]
        with conn.error_handler():
            conn.conn.add_ext_s(str(dn), modlist)

    def _add_as_ticketed_principal(self, dn, attributes):
        """ADD an entry over a GSSAPI bind as the current Kerberos ccache."""
        lines = ['dn: %s' % dn, 'changetype: add']
        for attr, values in attributes.items():
            for value in values:
                lines.append('%s: %s' % (attr, value))
        self.master.put_file_contents(TEST_LDIF, '\n'.join(lines) + '\n')
        return self.master.run_command(
            [paths.LDAPMODIFY, '-a', '-Y', 'GSSAPI',
             '-H', 'ldap://%s' % self.master.hostname, '-f', TEST_LDIF],
            raiseonerr=False)

    def _kinit_master_host(self):
        """Take tickets as this master's own host principal.

        The master's keytab already holds it; ipa-getkeytab would rotate the
        key of a principal the master itself uses.
        """
        self.master.run_command(['kinit', '-kt', paths.KRB5_KEYTAB,
                                 self._host_principal(self.master.hostname)])

    def _delete_as_dm(self, dn):
        conn = self.master.ldap_connect()
        try:
            try:
                conn.delete_entry(dn)
            except errors.NotFound:
                pass
        finally:
            conn.close()

    def _assert_absent(self, dn):
        conn = self.master.ldap_connect()
        try:
            assert not conn.entry_exists(dn), (
                '%s was created: a Kerberos principal is allowed in this '
                'container again' % dn)
        finally:
            conn.close()

    def test_principal_shape_rejected_in_dns_container(self):
        """
        A DNS record entry can also be a Kerberos principal: idnsRecord is the
        class the container's own entries use, krbPrincipalAux is what makes an
        entry a principal to the KDC.  The grant here, "Add DNS entries in a
        zone", is scoped by DN pattern only, so the zone's managedBy group can
        create such an entry - and admin holds allow(all) on the suffix, so
        before the hardening this ADD was granted.
        """
        dn = DN(('idnsname', TEST_DNS_CN), ('cn', 'dns'),
                self.master.domain.basedn)
        conn = self._connection(self.admin_dn,
                                self.master.config.admin_password)
        try:
            with pytest.raises(errors.ACIError):
                self._add_as_user(conn, dn, {
                    'objectClass': DNS_PRINCIPAL_OBJECT_CLASSES,
                    'idnsName': [TEST_DNS_CN],
                    'krbPrincipalName': ['%s@%s' % (TEST_DNS_CN, self.realm)],
                })
        finally:
            conn.close()

        self._assert_absent(dn)

    def test_principal_shape_rejected_in_custodia_container(self):
        """
        "IPA server hosts can create own Custodia secrets" and its Dogtag
        variant carry no targetfilter at all: the DN pattern is their only
        scope.  The container they point at holds secrets, not principals.
        """
        cn = 'test/%s' % self.master.hostname
        dn = DN(('cn', cn), ('cn', 'custodia'), ('cn', 'ipa'), ('cn', 'etc'),
                self.master.domain.basedn)
        conn = self._connection(self.admin_dn,
                                self.master.config.admin_password)
        try:
            with pytest.raises(errors.ACIError):
                self._add_as_user(conn, dn, {
                    # The RDN attribute of the container's DN pattern needs
                    # a structural class that allows it; krbPrincipalAux
                    # alone still makes the entry a principal to the KDC
                    # and to the deny rule, without demanding a second
                    # structural class.
                    'objectClass': AUX_PRINCIPAL_OBJECT_CLASSES,
                    'krbPrincipalName': ['%s@%s' % (cn, self.realm)],
                })
        finally:
            conn.close()

        self._assert_absent(dn)

    def test_dns_records_still_addable_in_a_zone(self):
        """The path the zone grant exists for is untouched."""
        zone = self.master.domain.name
        try:
            tasks.add_dns_record(self.master, zone, TEST_DNS_RECORD, 'a',
                                 ['192.0.2.1'])
            result = tasks.find_dns_record(self.master, zone,
                                           name=TEST_DNS_RECORD)
            assert TEST_DNS_RECORD in result.stdout_text
        finally:
            tasks.del_dns_record(self.master, zone, TEST_DNS_RECORD,
                                 del_all=True, raiseonerr=False)

    def test_server_host_cannot_plant_a_principal_in_ca_renewal(self):
        """
        "Add CA Certificates for renewals" is granted to the cn=ipaservers host
        group with no targetfilter, so an IPA server host can add entries under
        cn=ca_renewal,cn=ipa,cn=etc.  It may keep doing that; it may not use
        the same right to create a principal.
        """
        base = DN(('cn', 'ca_renewal'), ('cn', 'ipa'), ('cn', 'etc'),
                  self.master.domain.basedn)
        container_dn = DN(('cn', TEST_RENEWAL_CONTAINER)) + base
        principal_dn = DN(('cn', TEST_RENEWAL_CN)) + base
        self._kinit_master_host()
        try:
            result = self._add_as_ticketed_principal(container_dn, {
                'objectClass': ['top', 'nsContainer'],
                'cn': [TEST_RENEWAL_CONTAINER],
            })
            assert result.returncode == 0, (
                'an IPA server host can no longer add to the CA renewal '
                'container: %s' % result.stderr_text)

            result = self._add_as_ticketed_principal(principal_dn, {
                'objectClass': AUX_PRINCIPAL_OBJECT_CLASSES,
                'krbPrincipalName': ['%s@%s' % (TEST_RENEWAL_CN, self.realm)],
            })
            assert result.returncode != 0, (
                '%s was created: a server host can still plant a Kerberos '
                'principal in the CA renewal container' % principal_dn)
            assert 'Insufficient access' in result.stderr_text, (
                'the ADD was refused for a reason other than access control: '
                '%s' % result.stderr_text)
        finally:
            tasks.kinit_admin(self.master)
            self._delete_as_dm(container_dn)
            self._delete_as_dm(principal_dn)

    def test_host_cannot_enable_unconstrained_delegation(self):
        """
        A computer account may register its own service - "Hosts can add own
        services" - but it may not decide that the service is trusted for
        delegation.  The flag travels in the entry it creates, and 389-ds does
        not scope an 'add' right by attribute, so the rule has to be said about
        the value that attribute is allowed to carry.

        The identity is this master's own host principal: it is a computer
        account in cn=computers, its key is already in /etc/krb5.keytab, and
        the grant under test is written for exactly that subject.
        """
        service = '%s/%s@%s' % (TEST_HOST_SERVICE, self.master.hostname,
                                self.realm)
        service_dn = self._service_dn(service)
        self._kinit_master_host()
        try:
            result = self._add_as_ticketed_principal(
                service_dn,
                self._service_attributes(service, TICKET_FLAGS_DELEGATION))
            assert result.returncode != 0, (
                '%s was created with krbTicketFlags=%d: a computer account '
                'can enable unconstrained delegation for a service it creates'
                % (service_dn, TICKET_FLAGS_DELEGATION))
            assert 'Insufficient access' in result.stderr_text, (
                'the ADD was refused for a reason other than access control: '
                '%s' % result.stderr_text)

            # The control: this DN and this object class are exactly what the
            # "Hosts can add own services" grant covers (install/updates/
            # 20-aci.update), so a flagless service is still the host's own
            # service.
            result = self._add_as_ticketed_principal(
                service_dn,
                self._service_attributes(service, TICKET_FLAGS_PLAIN))
            assert result.returncode == 0, (
                'a host can no longer register its own service: %s'
                % result.stderr_text)
        finally:
            tasks.kinit_admin(self.master)
            self._delete_as_dm(service_dn)

    def test_delegation_flag_rejected_at_creation_for_admin(self):
        """
        The rule is not limited to computer accounts.  It is written on the
        suffix and names no subject but ldap:///all, so an administrator who
        holds allow(all) on the suffix is refused as well: an 'add' right does
        not carry the delegation decision.
        """
        service = '%s/%s@%s' % (TEST_ADMIN_SERVICE, self.master.hostname,
                                self.realm)
        service_dn = self._service_dn(service)
        conn = self._connection(self.admin_dn,
                                self.master.config.admin_password)
        try:
            with pytest.raises(errors.ACIError):
                self._add_as_user(
                    conn, service_dn,
                    self._service_attributes(service, TICKET_FLAGS_DELEGATION))
        finally:
            conn.close()
        try:
            self._assert_absent(service_dn)
        finally:
            self._delete_as_dm(service_dn)

    def test_service_add_with_delegation_flag_is_refused(self):
        """
        The refusal is visible through the API too, not only through raw LDAP:
        ipa service-add --ok-as-delegate writes the flag as part of the ADD.
        """
        service = '%s/%s' % (TEST_API_SERVICE, self.master.hostname)
        service_dn = self._service_dn('%s@%s' % (service, self.realm))
        try:
            result = self.master.run_command(
                ['ipa', 'service-add', service, '--ok-as-delegate=True'],
                raiseonerr=False)
            assert result.returncode != 0, (
                'ipa service-add --ok-as-delegate created the service: a '
                'delegation flag was accepted at creation'
            )
            assert 'Insufficient access' in result.stderr_text, (
                'the service was refused for a reason other than access '
                'control: %s' % result.stderr_text)
            self._assert_absent(service_dn)
        finally:
            self.master.run_command(['ipa', 'service-del', service],
                                    raiseonerr=False)

    def test_delegation_flag_settable_by_modification(self):
        """
        Creation is what is restricted, not the delegation decision itself.
        Granting the flag to an entry that already exists needs the write right
        on it, which is the privilege the policy asks for, so the documented
        path has to keep working.
        """
        service = '%s/%s' % (TEST_MOD_SERVICE, self.master.hostname)
        try:
            self.master.run_command(['ipa', 'service-add', service])
            self.master.run_command(['ipa', 'service-mod', service,
                                     '--ok-as-delegate=True'])
            result = self.master.run_command(
                ['ipa', 'service-show', service, '--all'])
            assert 'Trusted for delegation: True' in result.stdout_text, (
                'a service can no longer be made trusted for delegation by '
                'modification'
            )
        finally:
            self.master.run_command(['ipa', 'service-del', service],
                                    raiseonerr=False)
