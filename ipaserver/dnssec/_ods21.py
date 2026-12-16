#
# Copyright (C) 2020  FreeIPA Contributors see COPYING for license
#

from datetime import datetime, timezone
import os
import time
from ipaserver.dnssec._odsbase import AbstractODSDBConnection
from ipaserver.dnssec._odsbase import AbstractODSSignerConn
from ipaserver.dnssec._odsbase import ODS_SE_MAXLINE
from ipaplatform.constants import constants
from ipaplatform.paths import paths
from ipapython import ipautil

CLIENT_OPC_STDOUT = 0
CLIENT_OPC_EXIT = 4


# OpenDNSSEC 2.x keyState.type values (not the legacy KSM states).
KEY_STATE_RRSIG = 1
KEY_STATE_DNSKEY = 2
KEY_STATE_RRSIGDNSKEY = 3
KEY_STATE_PUBLISHED = frozenset((1, 2))  # rumoured, omnipresent
KEY_STATE_UNPUBLISHED = frozenset((0, 3))  # hidden, unretentive


class ODSDBConnection(AbstractODSDBConnection):
    reconcile_ods21 = True

    def get_zones(self):
        cur = self._db.execute("SELECT name from zone")
        rows = cur.fetchall()
        return [row['name'] for row in rows]

    def get_zone_id(self, zone_name):
        cur = self._db.execute(
            "SELECT id FROM zone WHERE LOWER(name)=LOWER(?)",
            (zone_name,))
        rows = cur.fetchall()
        return [row[0] for row in rows]

    @staticmethod
    def _completed_time(state, enabled, now):
        expected = (KEY_STATE_PUBLISHED if enabled
                    else KEY_STATE_UNPUBLISHED)
        if state is None or state['state'] not in expected:
            raise RuntimeError("Inconsistent ODS key lifecycle state")
        stamp = state['lastChange']
        if not isinstance(stamp, int) or not 0 < stamp <= now:
            raise RuntimeError("Invalid ODS transition timestamp")
        # lastChange is the last completed state change, not
        # necessarily the original publish/activate instant.  It is
        # sufficient for BIND to apply the already-made decision.
        # Do not generate future timestamps or reset them to now.
        return ipautil.datetime_from_utctimestamp(stamp, units=1)

    def get_keys_for_zone(self, zone_id):
        now = int(time.time())
        cur = self._db.execute(
            "SELECT hsmk.locator, hsmk.inception, hsmk.algorithm, "
            "hsmk.role, hsmk.isRevoked, kd.id AS key_data_id, "
            "kd.role AS data_role, kd.algorithm AS data_algorithm, "
            "kd.publish, kd.activeZsk, kd.activeKsk, kd.shouldRevoke "
            "FROM keyData AS kd "
            "LEFT JOIN hsmKey AS hsmk ON hsmk.id = kd.hsmKeyId "
            "WHERE kd.zoneId = ?", (zone_id,))
        for row in cur:
            if row['locator'] is None:
                raise RuntimeError("ODS keyData has no HSM key")
            key = dict()
            key['HSMkey_id'] = row['locator']
            # The date is stored in UTC format but OpenDNSSEC 1.4 was
            # returning a local tz format
            key['generate'] = ipautil.datetime_from_utctimestamp(
                row['inception'],
                units=1).astimezone().replace(tzinfo=None).isoformat(
                    sep=' ', timespec='seconds')
            key['algorithm'] = row['algorithm']
            # Keep the old HSM inception-based LDAP identity.  The
            # enforcer's per-zone keyData role must agree with that identity.
            if (row['role'] != row['data_role']
                    or row['algorithm'] != row['data_algorithm']):
                raise RuntimeError("Inconsistent ODS key role or algorithm")
            if row['shouldRevoke'] or row['isRevoked']:
                raise RuntimeError("ODS key revocation is not supported")
            if row['role'] == 2:
                key['keytype'] = 256
                active = row['activeZsk']
                sign_type = KEY_STATE_RRSIG
                other_active = row['activeKsk']
            elif row['role'] == 1:
                key['keytype'] = 257
                active = row['activeKsk']
                sign_type = KEY_STATE_RRSIGDNSKEY
                other_active = row['activeZsk']
            else:
                # BIND metadata here cannot express independent CSK roles.
                raise RuntimeError("Unsupported ODS key role: %s" % row['role'])
            if (row['publish'] not in (0, 1) or active not in (0, 1)
                    or other_active != 0):
                raise RuntimeError("Invalid ODS signing/publication flags")
            if active and not row['publish']:
                # BIND smart signing implies publication on activation.
                # Do not silently implement a different rollover method.
                raise RuntimeError("ODS requests signing with unpublished key")

            states = {}
            for state in self._db.execute(
                    "SELECT type, state, lastChange FROM keyState "
                    "WHERE keyDataId = ?", (row['key_data_id'],)):
                if state['type'] in states:
                    raise RuntimeError("Duplicate ODS keyState type")
                states[state['type']] = state

            publish_attr = ('idnsSecKeyPublish' if row['publish']
                            else 'idnsSecKeyDelete')
            sign_attr = ('idnsSecKeyActivate' if active
                         else 'idnsSecKeyInactive')
            key['bind_timestamps'] = {
                publish_attr: self._completed_time(
                    states.get(KEY_STATE_DNSKEY), row['publish'], now),
                sign_attr: self._completed_time(
                    states.get(sign_type), active, now),
            }
            yield key

    def new_key_metadata(self, ods_key):
        # Do not create references to generated, unpublished or already
        # withdrawn keys. Existing entries still need reconciliation.
        if 'idnsSecKeyPublish' not in ods_key:
            return None
        return ods_key

    @staticmethod
    def _past_timestamp(value, now):
        # LDAPEntry returns lists of UTC datetimes, possibly naive. The offline
        # preview uses generalized-time strings instead.
        if isinstance(value, (list, tuple)):
            if len(value) != 1:
                raise RuntimeError("Invalid LDAP key timestamp cardinality")
            value = value[0]
        if isinstance(value, str):
            value = datetime.strptime(value, '%Y%m%d%H%M%SZ').replace(
                tzinfo=timezone.utc)
        if not isinstance(value, datetime):
            raise RuntimeError("Invalid LDAP key timestamp")
        if value.tzinfo is None:
            # LDAP GeneralizedTime uses UTC, even with older IPA decoders.
            value = value.replace(tzinfo=timezone.utc)
        return value if value <= now else None

    def update_key_metadata(self, ldap_key, ods_key):
        # lastChange is not the historical time of the first publication or
        # signature: rumoured -> omnipresent and unretentive -> hidden also
        # change it. Keep completed dates while the decision stays the same.
        now = datetime.now(timezone.utc)
        changes = dict(ods_key)
        remove = set()
        for positive, negative in (
                ('idnsSecKeyPublish', 'idnsSecKeyDelete'),
                ('idnsSecKeyActivate', 'idnsSecKeyInactive')):
            previous = (self._past_timestamp(ldap_key[positive], now)
                        if positive in ldap_key else None)
            stopped = (self._past_timestamp(ldap_key[negative], now)
                       if negative in ldap_key else None)
            if positive in ods_key:
                # A new completed enable decision supersedes a previous
                # disable. A scheduled (future) LDAP date is not history.
                if previous is not None and stopped is None:
                    changes.pop(positive)
                if negative in ldap_key:
                    remove.add(negative)
            elif negative in ods_key:
                # Preserve the historical positive timestamp even when the
                # key retires. A completed negative timestamp overrides it
                # in BIND. Never retain a future positive transition.
                if positive in ldap_key and previous is None:
                    remove.add(positive)
                if stopped is not None:
                    changes.pop(negative)
            else:
                raise RuntimeError("Missing ODS lifecycle decision")
        for attr in remove:
            del ldap_key[attr]
        super().update_key_metadata(ldap_key, changes)

    def referenced_key_ids(self):
        """HSM locators referenced anywhere in the current KASP snapshot."""
        rows = self._db.execute(
            "SELECT h.locator FROM keyData kd LEFT JOIN hsmKey h "
            "ON h.id = kd.hsmKeyId")
        ids = set()
        for row in rows:
            if row[0] is None:
                raise RuntimeError("ODS keyData has no HSM key")
            ids.add(bytes.fromhex(row[0]))
        return ids


class ODSSignerConn(AbstractODSSignerConn):
    def read_cmd(self):
        msg = self._conn.recv(ODS_SE_MAXLINE)
        _opc = int(msg[0])
        msglen = int(msg[1]) << 8 + int(msg[2])
        cmd = msg[3:msglen - 1].strip()
        return cmd

    def send_reply_and_close(self, reply):
        prefix = bytearray([CLIENT_OPC_STDOUT, len(reply) >> 8,
                            len(reply) & 255])
        self._conn.sendall(prefix + reply)
        # 2nd message: CLIENT_OPC_EXIT, then len, msg len, exit code
        prefix = bytearray([CLIENT_OPC_EXIT, 0, 1, 0])
        self._conn.sendall(prefix)
        self._conn.close()


class ODSTask():
    def run_ods_setup(self):
        """Initialize a new kasp.db"""
        cmd = [paths.ODS_ENFORCER_DB_SETUP]
        return ipautil.run(cmd, stdin="y", runas=constants.ODS_USER)

    def run_ods_notify(self, **kwargs):
        """Notify ods-enforcerd to reload its conf."""
        cmd = [paths.ODS_ENFORCER, 'flush']

        # run commands as ODS user
        if os.geteuid() == 0:
            kwargs['runas'] = constants.ODS_USER

        return ipautil.run(cmd, **kwargs)

    def run_ods_policy_import(self, **kwargs):
        """Run OpenDNSSEC manager command to import policy."""
        cmd = [paths.ODS_ENFORCER, 'policy', 'import']

        # run commands as ODS user
        if os.geteuid() == 0:
            kwargs['runas'] = constants.ODS_USER
        ipautil.run(cmd, **kwargs)

    def run_ods_manager(self, params, **kwargs):
        """Run OpenDNSSEC manager command (ksmutil, enforcer)

        :param params: parameter for ODS command
        :param kwargs: additional arguments for ipautil.run()
        :return: result from ipautil.run()
        """
        assert params[0] != 'setup'

        cmd = [paths.ODS_ENFORCER]
        cmd.extend(params)

        # run commands as ODS user
        if os.geteuid() == 0:
            kwargs['runas'] = constants.ODS_USER

        return ipautil.run(cmd, **kwargs)
