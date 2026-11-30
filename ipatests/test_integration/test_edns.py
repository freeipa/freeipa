#
# Copyright (C) 2024  FreeIPA Contributors see COPYING for license
#
"""This covers tests for DNS over TLS related feature"""

from __future__ import absolute_import
import pytest
import textwrap
import os
import uuid
from ipatests.test_integration.test_caless import ExternalCA
from cryptography.hazmat.primitives import serialization
from ipatests.pytest_ipa.integration import tasks
from ipatests.test_integration.base import IntegrationTest
from ipatests.test_integration.test_dns import TestDNS
from ipatests.pytest_ipa.integration.firewall import Firewall
from ipaplatform.osinfo import osinfo
from ipaplatform.paths import paths
from ipatests.pytest_ipa.integration.resolver import (
    resolver as detect_resolver
)


def apply_enforced_dns_preconfig(host, master_ip, master_host,
                                 ca_cert_path, dest_cert_name):
    """
    Apply pre-configurations required for enforced
    DNS policy on client and replica.

    Args:
        host: The host object (client or replica) to configure
        master_ip: IP address of the IPA server/master
        master_host: The master host object to get certificate from
        ca_cert_path: Path to the CA certificate on the master
        dest_cert_name: Destination certificate filename in trust anchors
    """
    # Backup resolver before making any changes (with original resolver type)
    host.resolver.backup()

    # Get the network interface for routing
    iface_cmd = host.run_command([
        "bash", "-c",
        "nmcli -t -f DEVICE c show --active | head -1"
    ])
    iface = iface_cmd.stdout_text.strip()

    # Copy CA certificate to trust anchors using file operations
    ca_cert_data = master_host.get_file_contents(ca_cert_path)
    dest_ca_path = f"/etc/pki/ca-trust/source/anchors/{dest_cert_name}"
    host.put_file_contents(dest_ca_path, ca_cert_data)
    host.run_command(["update-ca-trust", "extract"])

    # Get the domain from the master host for search domain configuration
    domain = master_host.domain.name

    platform = tasks.get_platform(host)
    if platform in ['rhel', 'centos']:
        # RHEL/CentOS configuration
        # Configure dnsconfd (already installed in test class install method)
        host.run_command(["dnsconfd", "config", "install"])
        host.run_command(["systemctl", "enable", "--now", "dnsconfd"])
        host.run_command(["nmcli", "g", "reload"])

        # Configure DNS over TLS via NetworkManager device-specific settings.
        # Device-specific DNS settings work alongside global resolver config.
        # Set both DNS server and search domain so the client can resolve
        # the master's hostname via DoT.
        host.run_command([
            "nmcli", "device", "modify", iface,
            "ipv4.dns", f"dns+tls://{master_ip}",
            "ipv4.dns-search", domain
        ])

    elif platform == 'fedora':
        # Configure systemd-resolved for DNS over TLS
        host.run_command([
            "ln", "-sf", "/run/systemd/resolve/stub-resolv.conf",
            "/etc/resolv.conf"
        ])
        # Restart systemd-resolved to ensure DoT settings are fully applied
        # and resolv.conf is updated
        host.run_command(["systemctl", "restart", "systemd-resolved"])
        # Configure DNS over TLS via systemd-resolve per-interface settings
        # Per-interface DNS settings work alongside the global resolver config
        host.run_command([
            "systemd-resolve", "--set-dns", master_ip,
            "--set-dnsovertls=yes", f"--interface={iface}"
        ])
    else:
        raise ValueError(
            f"Unsupported OS for enforced DNS policy: {platform}"
        )

    # Re-detect resolver since we may have changed the resolver type
    # (e.g., from PlainFileResolver to ResolvedResolver on Fedora)
    # This ensures state tracking works correctly with the new resolver type
    # Store the original resolver so we can restore from it during uninstall
    host._enforced_dns_original_resolver = host.resolver
    host.resolver = detect_resolver(host)
    host.resolver.current_state = host.resolver._get_state()


def restore_enforced_dns_resolver(host):
    """
    Restore resolver state after enforced DNS preconfig.

    This restores the original resolver backup created by
    apply_enforced_dns_preconfig() and syncs host.resolver state.
    """
    if not hasattr(host, '_enforced_dns_original_resolver'):
        return
    original_resolver = host._enforced_dns_original_resolver
    if original_resolver.has_backups():
        original_resolver.current_state = original_resolver._get_state()
        original_resolver.restore()
        # Sync host.resolver state since original_resolver changed the config
        host.resolver.backups.clear()
        host.resolver.current_state = host.resolver._get_state()
    delattr(host, '_enforced_dns_original_resolver')


def dot_port_connected(client, server):
    """Check that the server's DNS over TLS port accepts a TLS connection."""
    tls = client.run_command(
        ["bash", "-c",
         "echo | timeout 5 openssl s_client -connect %s:853 "
         "-servername %s 2>&1 || true"
         % (server.ip, server.hostname)],
        raiseonerr=False)
    return "CONNECTED" in tls.stdout_text


def setup_dns_over_tls_environment(cls):
    """
    Setup DNS over TLS environment for test classes.

    Args:
        cls: The test class with master, replicas, and clients attributes
    """
    # Configuration: (host, setup_firewall, install_package)
    hosts_config = [
        (cls.master, True, True),
        (cls.replicas[0], True, True),
        (cls.clients[0], False, True),
    ]

    for host, setup_firewall, install_package in hosts_config:
        # Setup firewall if requested
        if setup_firewall:
            Firewall(host).enable_service("dns-over-tls")
        # Install appropriate package based on host type
        if install_package:
            # Detect if client or server based on hostname
            if 'client' in host.hostname.lower():
                package = '*ipa-client-encrypted-dns'
            else:
                package = '*ipa-server-encrypted-dns'
            host.run_command([
                '/usr/bin/dnf', 'install', '-y', '--allowerasing', package
            ])


def verify_queries_encrypted(master, replicas, clients,
                             forwarder="1.1.1.1",
                             dns_hostname="freeipa.org"):
    """
    Helper function to verify that queries are encrypted and
    routed to the specified forwarder.
    """
    unbound_log_cfg = textwrap.dedent("""
    server:
        verbosity: 3
        log-queries: yes
        cache-min-ttl: 0
        cache-max-ttl: 0
    """)
    # Use a unique name so neither named nor unbound can answer from cache;
    # the query must reach the upstream forwarder.
    query = "%s.%s" % (uuid.uuid4().hex, dns_hostname)

    for server in [master] + replicas:
        server.put_file_contents(
            os.path.join(paths.UNBOUND_CONFIG_DIR, "log.conf"),
            unbound_log_cfg,
        )
        server.run_command(["systemctl", "restart", "unbound"])
        server.run_command(
            ["journalctl", "--flush", "--rotate", "--vacuum-time=1s"]
        )
        server.run_command(["dig", query])
        log_output = server.run_command(
            ["journalctl", "-u", "unbound", "--grep", forwarder],
            raiseonerr=False)
        assert forwarder in log_output.stdout_text, (
            f"Forwarder {forwarder} not found in logs on "
            f"{server.hostname}"
        )
        server.run_command(
            ["journalctl", "--flush", "--rotate", "--vacuum-time=1s"]
        )

    for client in clients:
        client.run_command(["dig", query])
        log_output = master.run_command(
            ["journalctl", "-u", "unbound", "--grep", forwarder],
            raiseonerr=False)

        assert forwarder in log_output.stdout_text, (
            f"Forwarder {forwarder} not found in logs on master for "
            f"client {client.hostname}"
        )


@pytest.mark.skipif(
    osinfo.id == 'fedora' and osinfo.version_number == (41,),
    reason='Encrypted DNS not supported in fedora 41')
class TestDNSOverTLS(IntegrationTest):
    """Tests for DNS over TLS feature."""

    topology = 'line'
    num_replicas = 1
    num_clients = 1

    @classmethod
    def install(cls, mh):
        setup_dns_over_tls_environment(cls)

    def test_install_dnsovertls_invalid_ca(self):
        """
        This test checks that the installers throws an error
        when invalid cert is specified.
        """
        bad_ca_cnf = textwrap.dedent("""
        [ req ]
        x509_extensions = v3_ca
        [ v3_ca ]
        basicConstraints = critical,CA:false
        """)
        self.master.put_file_contents("/bad_ca.cnf", bad_ca_cnf)
        self.master.run_command(["openssl", "req", "-newkey", "rsa:2048",
                                 "-nodes", "-keyout",
                                 "/etc/pki/tls/certs/privkey-invalid.pem",
                                 "-x509", "-days", "36500", "-out",
                                 "/etc/pki/tls/certs/certificate-invalid.pem",
                                 "-subj",
                                 ("/C=ES/ST=Andalucia/L=Sevilla/O=CompanyName/"
                                  "OU=IT/CN=www.example.com/"
                                  "emailAddress=email@example.com"),
                                 "-config", "/bad_ca.cnf"])
        args = [
            "--dns-over-tls",
            "--dot-forwarder", "1.1.1.1#cloudflare-dns.com",
            "--dns-over-tls-cert",
            "/etc/pki/tls/certs/certificate-invalid.pem",
            "--dns-over-tls-key",
            "/etc/pki/tls/certs/privkey-invalid.pem"
        ]
        res = tasks.install_master(self.master, extra_args=args,
                                   raiseonerr=False)
        assert "Not a valid CA certificate: " in res.stderr_text
        tasks.uninstall_master(self.master)

    def test_install_dnsovertls_without_setup_dns_master(self):
        """
        This test installs an IPA server using the --dns-over-tls option
        without using setup-dns option, and captures warnings that appear.
        """
        self.master.run_command(["ipa-server-install", "--uninstall", "-U"])
        args = [
            "--dns-over-tls",
        ]
        res = tasks.install_master(
            self.master, extra_args=args, setup_dns=False)
        assert ("Warning: --dns-over-tls option specified without "
                "--setup-dns, ignoring") in res.stdout_text
        tasks.uninstall_master(self.master)

    def test_install_dnsovertls_with_invalid_ipaddress_master(self):
        """
        This test installs an IPA server using the --dns-over-tls
        option with an invalid IP address.
        """
        args = [
            "--dns-over-tls",
            "--dot-forwarder", "198.168.0.0.1#example-dns.test",
        ]
        res = tasks.install_master(self.master, extra_args=args,
                                   raiseonerr=False)
        assert ("--dot-forwarder invalid: DoT forwarder must be in "
                "the format of '1.2.3.4#dns.example.test'") in res.stderr_text
        tasks.uninstall_master(self.master)

    def test_validate_DoT_options_master(self):
        """
        Tests that DoT options are displayed correctly on master.
        """
        cmdout = self.master.run_command(
            ['ipa-server-install', '--help'])
        assert '''--dot-forwarder=DOT_FORWARDERS
                        Add a DNS over TLS forwarder. This option can be used
                        multiple times''' in cmdout.stdout_text  # noqa: E501
        assert '''--dns-over-tls-cert=DNS_OVER_TLS_CERT
                        Certificate to use for DNS over TLS. If empty, a new
                        certificate will be requested from IPA CA''' in cmdout.stdout_text  # noqa: E501
        assert '''--dns-over-tls-key=DNS_OVER_TLS_KEY
                        Key for certificate specified in --dns-over-tls-cert''' in cmdout.stdout_text  # noqa: E501
        assert '''--dns-over-tls      Configure DNS over TLS''' in cmdout.stdout_text  # noqa: E501

    def test_validate_DoT_options_replica(self):
        """
        Tests that DoT options are displayed correctly on replica.
        """
        cmdout = self.replicas[0].run_command(
            ['ipa-server-install', '--help'])
        assert '''--dot-forwarder=DOT_FORWARDERS
                        Add a DNS over TLS forwarder. This option can be used
                        multiple times''' in cmdout.stdout_text
        assert '''--dns-over-tls-cert=DNS_OVER_TLS_CERT
                        Certificate to use for DNS over TLS. If empty, a new
                        certificate will be requested from IPA CA''' in cmdout.stdout_text  # noqa: E501
        assert '''--dns-over-tls-key=DNS_OVER_TLS_KEY
                        Key for certificate specified in --dns-over-tls-cert''' in cmdout.stdout_text  # noqa: E501
        assert '''--dns-over-tls      Configure DNS over TLS''' in cmdout.stdout_text  # noqa: E501

    def test_validate_DoT_options_client(self):
        """
        Tests that DoT options are displayed correctly on client.
        """
        cmdout = self.clients[0].run_command(
            ['ipa-client-install', '--help'])
        assert '''--dns-over-tls      Configure DNS over TLS''' in cmdout.stdout_text  # noqa: E501


@pytest.mark.skipif(
    osinfo.id == 'fedora' and osinfo.version_number < (42,),
    reason='Encrypted DNS not supported in Fedora < 42')
class TestDNSOverTLS_RelaxedPolicy(IntegrationTest):
    """Tests for DNS over TLS feature."""

    topology = 'line'
    num_replicas = 1
    num_clients = 1

    @classmethod
    def install(cls, mh):
        setup_dns_over_tls_environment(cls)

    def test_dot_relaxed_dns_policy_with_IPA_CA(self):
        """
        This test installs IPA server, replica, and client with
        --no-dnssec-validation option, relaxed DNS policy, and
        with IPA CA, ensuring all queries are encrypted.
        """
        args = [
            "--dns-over-tls",
            "--dot-forwarder", "1.1.1.1#cloudflare-dns.com",
            "--no-dnssec-validation",
            "--dns-policy", "relaxed"
        ]
        tasks.install_master(self.master, extra_args=args)

        self.clients[0].put_file_contents(
            paths.RESOLV_CONF,
            "nameserver %s" % self.master.ip
        )
        args = [
            "--dns-over-tls",
            "--no-dnssec-validation"
        ]
        tasks.install_client(
            self.master,
            self.clients[0],
            nameservers=None,
            extra_args=args
        )

        args = [
            "--dns-over-tls",
            "--dot-forwarder", "1.1.1.1#cloudflare-dns.com",
            "--no-dnssec-validation",
            "--dns-policy", "relaxed"
        ]
        tasks.install_replica(
            self.master,
            self.replicas[0],
            setup_dns=True,
            extra_args=args
        )
        verify_queries_encrypted(
            self.master,
            [self.replicas[0]],
            [self.clients[0]]
        )

    def test_client_nsupdate_over_dot(self):
        """
        An enrolled client can update its own A record over DNS over TLS.

        The update uses GSS-TSIG against the server on port 853.
        """
        client = self.clients[0]
        hostname = client.hostname
        principal = "host/%s@%s" % (hostname, client.domain.realm)
        nsupdate_file = "/tmp/dot-nsupdate.txt"
        nsupdate_content = (
            "server %s 853\n"
            "update delete %s. A\n"
            "update add %s. 1200 IN A %s\n"
            "send\n"
        ) % (self.master.hostname, hostname, hostname, client.ip)
        client.put_file_contents(nsupdate_file, nsupdate_content)
        client.run_command(
            ["kinit", "-k", "-t", paths.KRB5_KEYTAB, principal])
        result = client.run_command([
            "nsupdate", "-g", "-v", "-D",
            "-p", "853", "-S", "-H", self.master.hostname,
            nsupdate_file
        ])
        assert "NOERROR" in result.stdout_text
        record = tasks.find_dns_record(
            self.master, client.domain.name, hostname.split(".", 1)[0])
        assert client.ip in record.stdout_text
        client.run_command(["rm", "-f", nsupdate_file], raiseonerr=False)

    def test_relaxed_allows_non_dot_client_and_plaintext_fallback(self):
        """
        Under the relaxed policy plaintext DNS keeps working.

        A client installed without --dns-over-tls still resolves through
        the server on port 53, including when port 853 is blocked.
        """
        reject_853 = (
            "rule family=\"ipv4\" port port=\"853\" protocol=\"tcp\" reject")
        # Replace the DoT client with one that does not use DNS over TLS
        tasks.uninstall_client(self.clients[0])
        self.clients[0].put_file_contents(
            paths.RESOLV_CONF,
            "nameserver %s" % self.master.ip
        )
        tasks.install_client(
            self.master,
            self.clients[0],
            nameservers=None
        )

        # Block DNS over TLS and check plaintext DNS still works
        self.master.run_command(
            ["firewall-cmd", "--add-rich-rule", reject_853])
        try:
            assert not dot_port_connected(self.clients[0], self.master)
            result = self.clients[0].run_command(
                ["dig", "@%s" % self.master.ip, "+time=2", "+tries=1",
                 "+short", "SOA", self.master.domain.name],
                raiseonerr=False)
            assert result.returncode == 0
            assert result.stdout_text.strip()
        finally:
            self.master.run_command(
                ["firewall-cmd", "--remove-rich-rule", reject_853],
                raiseonerr=False)

    def test_relaxed_replica_dot_config(self):
        """
        A replica with the relaxed policy accepts plaintext DNS and
        forwards upstream over DNS over TLS.

        Plaintext DNS is served on any address and unbound forwards to
        the configured DoT server.
        """
        named_conf = self.replicas[0].get_file_contents(
            paths.NAMED_CONF, encoding='utf-8')
        assert 'listen-on tls local-tls { any; };' in named_conf
        assert 'listen-on { any; };' in named_conf

        unbound_conf = self.replicas[0].get_file_contents(
            paths.UNBOUND_CONF, encoding='utf-8')
        assert 'forward-addr: 1.1.1.1#cloudflare-dns.com' in unbound_conf

    def test_uninstall_all(self):
        """
        This test ensures that all hosts can be uninstalled correctly.
        """
        tasks.uninstall_client(self.clients[0])
        tasks.uninstall_replica(self.master, self.replicas[0])
        tasks.uninstall_master(self.master)

    def test_dot_relaxed_dns_policy_with_external_ca(self):
        """
        This test installs IPA server, replica, and client with
        --no-dnssec-validation option, relaxed DNS policy, and
        with external CA, ensuring all queries are encrypted.
        """
        # Install Master with external CA
        # Create external CA cert + key.
        external_ca = ExternalCA(days=36500)
        cert_pem = external_ca.create_ca()
        key_pem = external_ca.ca_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
        cert_dest = "/etc/pki/tls/certs/certificate.pem"
        key_dest = "/etc/pki/tls/certs/privkey.pem"

        self.master.put_file_contents(cert_dest, cert_pem)
        self.master.put_file_contents(key_dest, key_pem)

        args = [
            "--dns-over-tls",
            "--dot-forwarder", "1.1.1.1#cloudflare-dns.com",
            "--dns-over-tls-cert", cert_dest,
            "--dns-over-tls-key", key_dest,
            "--no-dnssec-validation",
            "--dns-policy", "relaxed"
        ]
        tasks.install_master(self.master, extra_args=args)

        # Install Client with external CA
        self.clients[0].put_file_contents(
            paths.RESOLV_CONF,
            "nameserver %s" % self.master.ip
        )
        dest_file = "/etc/pki/ca-trust/source/anchors/certificate.pem"
        data = self.master.get_file_contents(cert_dest)
        self.clients[0].transport.put_file_contents(dest_file, data)
        self.clients[0].run_command(["update-ca-trust", "extract"])

        args = [
            "--dns-over-tls",
            "--no-dnssec-validation"
        ]
        tasks.install_client(
            self.master,
            self.clients[0],
            nameservers=None,
            extra_args=args
        )

        # Install Replica with external CA
        dest_file = "/etc/pki/ca-trust/source/anchors/certificate.pem"
        data = self.master.get_file_contents(cert_dest)
        self.clients[0].transport.put_file_contents(dest_file, data)

        self.replicas[0].run_command(["update-ca-trust", "extract"])
        args = [
            "--dns-over-tls",
            "--dot-forwarder", "1.1.1.1#cloudflare-dns.com",
            "--no-dnssec-validation",
            "--dns-policy", "relaxed"
        ]
        tasks.install_replica(
            self.master,
            self.replicas[0],
            setup_dns=True,
            extra_args=args
        )

        verify_queries_encrypted(
            self.master,
            [self.replicas[0]],
            [self.clients[0]]
        )


@pytest.mark.skipif(
    osinfo.id == 'fedora' and osinfo.version_number < (42,),
    reason='Encrypted DNS not supported in Fedora < 42')
class TestDNSOverTLS_EnforcedPolicy_IPA_CA(IntegrationTest):
    """Tests for DNS over TLS feature with enforced policy and IPA CA."""

    topology = 'line'
    num_replicas = 1
    num_clients = 1

    @classmethod
    def install(cls, mh):
        # Install dnsconfd on RHEL/CentOS before setup_dns_over_tls_environment
        # as encrypted-dns packages may modify DNS config
        setup_dns_over_tls_environment(cls)

    def test_dot_enforced_dns_policy_with_ipa_ca(self):
        """
        This test installs IPA server, replica, and client with
        --no-dnssec-validation option, enforced DNS policy, and
        with IPA CA, ensuring all queries are encrypted.
        """
        # Install master first with enforced policy
        args = [
            "--dns-over-tls",
            "--dot-forwarder", "1.1.1.1#cloudflare-dns.com",
            "--no-dnssec-validation",
            "--dns-policy", "enforced",
            "--ip-address", self.master.ip
        ]
        tasks.install_master(self.master, extra_args=args)

        # Apply pre-configuration on client before installation
        # This configures the resolver with master IP and domain
        apply_enforced_dns_preconfig(
            self.clients[0], self.master.ip, self.master,
            paths.IPA_CA_CRT, "ca.crt"
        )
        # Install client with enforced policy
        args = [
            "--dns-over-tls",
            "--no-dnssec-validation",
            "--ip-address", self.clients[0].ip
        ]
        tasks.install_client(
            self.master,
            self.clients[0],
            nameservers=None,
            extra_args=args
        )

        # Apply pre-configuration on replica before installation
        apply_enforced_dns_preconfig(
            self.replicas[0], self.master.ip, self.master,
            paths.IPA_CA_CRT, "ipa-ca.crt"
        )
        # Install replica with enforced policy
        args = [
            "--dns-over-tls",
            "--dot-forwarder", "1.1.1.1#cloudflare-dns.com",
            "--no-dnssec-validation",
            "--dns-policy", "enforced"
        ]
        tasks.install_replica(
            self.master,
            self.replicas[0],
            setup_dns=True,
            extra_args=args
        )

        # Verify that queries are encrypted
        verify_queries_encrypted(
            self.master,
            [self.replicas[0]],
            [self.clients[0]]
        )

    def test_enforced_policy_rejects_plaintext_dns(self):
        """
        Under the enforced policy plaintext DNS is only served locally.

        A remote plaintext query is refused while DNS over TLS on port
        853 keeps answering.
        """
        named_conf = self.master.get_file_contents(
            paths.NAMED_CONF, encoding='utf-8')
        assert 'listen-on tls local-tls { any; };' in named_conf
        assert 'listen-on { 127.0.0.1; };' in named_conf
        # Positive control: DoT keeps working, so the failure below is
        # caused by the policy and not by an unreachable server.
        assert dot_port_connected(self.clients[0], self.master)

        result = self.clients[0].run_command(
            ["dig", "@%s" % self.master.ip, "+time=2", "+tries=1",
             "+short", "SOA", self.master.domain.name],
            raiseonerr=False)
        assert result.returncode != 0
        output = (result.stdout_text + result.stderr_text).lower()
        assert ("communications error" in output
                or "connection refused" in output
                or "connection timed out" in output)

    def test_enforced_policy_client_and_replica_dot_config(self):
        """
        The enforced policy is applied to the client and the replica.

        The client resolves through its local unbound, which forwards to
        the master over DNS over TLS, and the replica serves plaintext
        DNS only on 127.0.0.1.
        """
        client = self.clients[0]
        resolv = client.get_file_contents(paths.RESOLV_CONF, encoding='utf-8')
        assert "nameserver 127.0.0.55" in resolv

        unbound_conf = client.get_file_contents(
            paths.UNBOUND_CONF, encoding='utf-8')
        assert ("forward-addr: %s#%s" % (
            self.master.ip, self.master.hostname)) in unbound_conf

        # Resolve the IPA zone through the client's encrypted resolver
        result = client.run_command(
            ["dig", "+short", "SOA", self.master.domain.name])
        assert result.stdout_text.strip()

        named_conf = self.replicas[0].get_file_contents(
            paths.NAMED_CONF, encoding='utf-8')
        assert 'listen-on { 127.0.0.1; };' in named_conf

    def test_uninstall_all_enforced_ipa_ca(self):
        """
        This test ensures that all hosts can be uninstalled correctly.
        """
        for host in [self.clients[0], self.replicas[0]]:
            restore_enforced_dns_resolver(host)
        tasks.uninstall_client(self.clients[0])
        tasks.uninstall_replica(self.master, self.replicas[0])
        tasks.uninstall_master(self.master)


@pytest.mark.skipif(
    osinfo.id == 'fedora' and osinfo.version_number < (42,),
    reason='Encrypted DNS not supported in Fedora < 42')
class TestDNSOverTLS_EnforcedPolicy_External_CA(IntegrationTest):
    """Tests for DNS over TLS feature with enforced policy and external CA."""

    topology = 'line'
    num_replicas = 1
    num_clients = 1

    @classmethod
    def install(cls, mh):
        # Install dnsconfd on RHEL/CentOS before setup_dns_over_tls_environment
        # as encrypted-dns packages may modify DNS config
        setup_dns_over_tls_environment(cls)

    def test_dot_enforced_dns_policy_with_external_ca(self):
        """
        This test installs IPA server, replica, and client with
        --no-dnssec-validation option, enforced DNS policy, and
        with external CA, ensuring all queries are encrypted.
        """
        # Create external CA cert + key
        external_ca = ExternalCA(days=36500)
        cert_pem = external_ca.create_ca()
        key_pem = external_ca.ca_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
        cert_dest = "/etc/pki/tls/certs/certificate.pem"
        key_dest = "/etc/pki/tls/certs/privkey.pem"

        self.master.put_file_contents(cert_dest, cert_pem)
        self.master.put_file_contents(key_dest, key_pem)

        # Install master with external CA and enforced policy
        args = [
            "--dns-over-tls",
            "--dot-forwarder", "1.1.1.1#cloudflare-dns.com",
            "--dns-over-tls-cert", cert_dest,
            "--dns-over-tls-key", key_dest,
            "--no-dnssec-validation",
            "--dns-policy", "enforced",
            "--ip-address", self.master.ip
        ]
        tasks.install_master(self.master, extra_args=args)

        # Apply pre-configuration on client before installation
        # (includes CA cert setup)
        # This configures the resolver with master IP and domain
        apply_enforced_dns_preconfig(
            self.clients[0], self.master.ip, self.master,
            cert_dest, "certificate.pem"
        )
        # Install client with enforced policy
        args = [
            "--dns-over-tls",
            "--no-dnssec-validation",
            "--ip-address", self.clients[0].ip
        ]
        tasks.install_client(
            self.master,
            self.clients[0],
            nameservers=None,
            extra_args=args
        )

        # Apply pre-configuration on replica before installation
        # (includes CA cert setup)
        apply_enforced_dns_preconfig(
            self.replicas[0], self.master.ip, self.master,
            cert_dest, "certificate.pem"
        )

        # Install replica with external CA and enforced policy
        args = [
            "--dns-over-tls",
            "--dot-forwarder", "1.1.1.1#cloudflare-dns.com",
            "--no-dnssec-validation",
            "--dns-policy", "enforced"
        ]
        tasks.install_replica(
            self.master,
            self.replicas[0],
            setup_dns=True,
            extra_args=args
        )

        # Verify that queries are encrypted
        verify_queries_encrypted(
            self.master,
            [self.replicas[0]],
            [self.clients[0]]
        )

    def test_uninstall_all_enforced_external_ca(self):
        """
        This test ensures that all hosts can be uninstalled correctly.
        """
        for host in [self.clients[0], self.replicas[0]]:
            restore_enforced_dns_resolver(host)
        tasks.uninstall_client(self.clients[0])
        tasks.uninstall_replica(self.master, self.replicas[0])
        tasks.uninstall_master(self.master)


@pytest.mark.skipif(
    osinfo.id == 'fedora' and osinfo.version_number == (41,),
    reason='Encrypted DNS not supported in fedora 41')
class TestDNS_DoT(TestDNS):

    @classmethod
    def install(cls, mh):
        tasks.install_packages(cls.master, ['*ipa-server-encrypted-dns'])
        args = [
            "--dns-over-tls",
            "--dot-forwarder", "1.1.1.1#cloudflare-dns.com"
        ]
        tasks.install_master(cls.master, extra_args=args)

    def test_check_dot_forwarder_added_in_ipa_conf(self):
        """
        This test checks that forwarders is listed in
        dnsserver-show command and also the dot forwarder is
        added to unbound and included in
        /etc/unbound/conf.d/zzz-ipa.conf
        """
        msg = 'Forwarders: 127.0.0.55'
        cmd1 = self.master.run_command(
            ["ipa", "dnsserver-show", self.master.hostname]
        )
        assert msg in cmd1.stdout_text
        contents = self.master.get_file_contents(
            paths.UNBOUND_CONF, encoding='utf-8'
        )
        assert 'forward-addr: 1.1.1.1#cloudflare-dns.com' in contents


@pytest.mark.skipif(
    osinfo.id == 'fedora' and osinfo.version_number < (42,),
    reason='Encrypted DNS not supported in Fedora < 42')
class TestDNSOverTLS_ReconfigureAndReplicaNoDNS(IntegrationTest):
    """Tests for DNS over TLS via ipa-dns-install and replica without DNS."""

    topology = 'line'
    num_replicas = 1
    num_clients = 0

    @classmethod
    def install(cls, mh):
        Firewall(cls.master).enable_service("dns-over-tls")
        for host in [cls.master, cls.replicas[0]]:
            tasks.install_packages(host, ['*ipa-server-encrypted-dns'])

    def test_enable_dot_on_existing_dns_via_ipa_dns_install(self):
        """
        DNS over TLS can be enabled on an existing DNS server.

        Running ipa-dns-install with --dns-over-tls updates the server
        without reinstalling it.
        """
        tasks.install_master(self.master)
        named_before = self.master.get_file_contents(
            paths.NAMED_CONF, encoding='utf-8')
        assert 'listen-on tls local-tls' not in named_before

        args = [
            "--dns-over-tls",
            "--dot-forwarder", "1.1.1.1#cloudflare-dns.com",
            "--no-dnssec-validation",
            "--dns-policy", "relaxed"
        ]
        tasks.install_dns(self.master, extra_args=args)

        named_conf = self.master.get_file_contents(
            paths.NAMED_CONF, encoding='utf-8')
        assert 'listen-on tls local-tls { any; };' in named_conf
        contents = self.master.get_file_contents(
            paths.UNBOUND_CONF, encoding='utf-8')
        assert 'forward-addr: 1.1.1.1#cloudflare-dns.com' in contents
        verify_queries_encrypted(self.master, [], [])

    def test_replica_without_dns_uses_client_like_dot(self):
        """
        A replica without the DNS service gets a client-like DoT config.

        Its unbound is configured to forward to the master over TLS and
        is running, while the replica keeps the DNS server role disabled.
        """
        self.replicas[0].put_file_contents(
            paths.RESOLV_CONF,
            "nameserver %s" % self.master.ip
        )
        args = [
            "--dns-over-tls"
        ]
        tasks.install_replica(
            self.master,
            self.replicas[0],
            setup_dns=False,
            promote=False,
            nameservers=None,
            extra_args=args
        )

        contents = self.replicas[0].get_file_contents(
            paths.UNBOUND_CONF, encoding='utf-8')
        assert ("forward-addr: %s#%s" % (
            self.master.ip, self.master.hostname)) in contents
        assert 'forward-tls-upstream: yes' in contents

        active = self.replicas[0].run_command(
            ["systemctl", "is-active", "unbound"], raiseonerr=False)
        assert active.stdout_text.strip() == "active"

        role = self.master.run_command([
            "ipa", "server-role-show", self.replicas[0].hostname,
            "DNS server"
        ])
        assert "Role status: enabled" not in role.stdout_text
