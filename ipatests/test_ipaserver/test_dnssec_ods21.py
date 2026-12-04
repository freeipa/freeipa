#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#

import sqlite3
from datetime import datetime, timezone

import pytest

from ipaserver.dnssec._ods21 import ODSDBConnection
from ipaserver.dnssec._odsbase import AbstractODSDBConnection


CREATED = 1700000000
PUBLISHED = CREATED + 100
SIGNED = CREATED + 200


def utc(timestamp):
    return datetime.fromtimestamp(timestamp, timezone.utc)


@pytest.fixture
def ods():
    connection = ODSDBConnection.__new__(ODSDBConnection)
    connection._db = sqlite3.connect(":memory:")
    connection._db.row_factory = sqlite3.Row
    connection._db.executescript("""
        CREATE TABLE hsmKey (
            id INTEGER PRIMARY KEY, locator TEXT, inception INTEGER,
            algorithm INTEGER, role INTEGER, state INTEGER,
            isRevoked INTEGER
        );
        CREATE TABLE keyData (
            id INTEGER PRIMARY KEY, zoneId INTEGER, hsmKeyId INTEGER,
            role INTEGER, algorithm INTEGER, publish INTEGER,
            activeZsk INTEGER, activeKsk INTEGER, shouldRevoke INTEGER
        );
        CREATE TABLE keyState (
            keyDataId INTEGER, type INTEGER, state INTEGER,
            lastChange INTEGER
        );
    """)
    yield connection
    connection.close()


def add_key(ods, key_id=1, role=2, publish=1, active=1,
            dnskey_state=2, signing_state=2, hsm_state=2, zone=1,
            hsm_key_id=None):
    if hsm_key_id is None:
        hsm_key_id = key_id
        ods._db.execute("INSERT INTO hsmKey VALUES (?, ?, ?, 8, ?, ?, 0)",
                        (key_id, '%032x' % key_id, CREATED, role, hsm_state))
    ods._db.execute("INSERT INTO keyData VALUES (?, ?, ?, ?, 8, ?, ?, ?, 0)",
                    (key_id, zone, hsm_key_id, role, publish,
                     active if role == 2 else 0, active if role == 1 else 0))
    ods._db.executemany("INSERT INTO keyState VALUES (?, ?, ?, ?)", [
        (key_id, 2, dnskey_state, PUBLISHED),
        (key_id, 1 if role == 2 else 3, signing_state, SIGNED),
    ])


def get_metadata(ods):
    return list(ods.get_keys_for_zone(1))[0]['bind_timestamps']


@pytest.mark.parametrize('role', [1, 2])
@pytest.mark.parametrize('publish,active,dnskey_state,signing_state', [
    (0, 0, 0, 0),  # generated but not published
    (1, 0, 1, 0),  # prepublished
    (1, 1, 2, 1),  # starting to sign (ready/rumoured)
    (1, 1, 2, 2),  # active
    (1, 0, 2, 3),  # retired, still published
    (0, 0, 3, 3),  # no longer published
])
def test_completed_lifecycle(ods, role, publish, active,
                             dnskey_state, signing_state):
    add_key(ods, role=role, publish=publish, active=active,
            dnskey_state=dnskey_state, signing_state=signing_state)
    metadata = get_metadata(ods)
    assert metadata == {
        'idnsSecKeyPublish' if publish else 'idnsSecKeyDelete': utc(PUBLISHED),
        'idnsSecKeyActivate' if active else 'idnsSecKeyInactive': utc(SIGNED),
    }
    assert list(ods.get_keys_for_zone(1))[0]['keytype'] == (
        257 if role == 1 else 256)
    assert get_metadata(ods) == metadata


def test_hsm_state_does_not_determine_lifecycle(ods):
    add_key(ods, key_id=1, hsm_state=2)
    add_key(ods, key_id=2, publish=0, active=0,
            dnskey_state=0, signing_state=0, hsm_state=2)
    add_key(ods, key_id=3, hsm_state=3, zone=2)
    keys = {key['HSMkey_id']: key['bind_timestamps']
            for key in ods.get_keys_for_zone(1)}
    assert len(keys) == 2
    assert 'idnsSecKeyActivate' in keys['%032x' % 1]
    assert 'idnsSecKeyDelete' in keys['%032x' % 2]


def test_reconcile_existing_entry(ods):
    add_key(ods)
    entry = {'cn': 'unchanged', 'idnsSecKeyPublish': utc(CREATED),
             'idnsSecKeyInactive': utc(CREATED),
             'idnsSecKeyDelete': utc(CREATED), 'custom': 'keep'}
    active = get_metadata(ods)
    ods.update_key_metadata(entry, active)
    assert entry == dict(active, cn='unchanged', custom='keep')
    # Retiring a key stops signing but does not yet unpublish it.
    ods._db.execute('UPDATE keyData SET activeZsk=0 WHERE id=1')
    ods._db.execute('UPDATE keyState SET state=3 WHERE type=1')
    retired = get_metadata(ods)
    ods.update_key_metadata(entry, retired)
    assert entry == dict({**active, **retired}, cn='unchanged', custom='keep')
    assert 'idnsSecKeyPublish' in entry
    # Only an explicit completed unpublication decision removes DNSKEY.
    ods._db.execute('UPDATE keyData SET publish=0 WHERE id=1')
    ods._db.execute('UPDATE keyState SET state=0 WHERE type=2')
    unpublished = get_metadata(ods)
    ods.update_key_metadata(entry, unpublished)
    expected = dict({**active, **retired, **unpublished},
                    cn='unchanged', custom='keep')
    assert entry == expected
    ods.update_key_metadata(entry, unpublished)
    assert entry == expected
    # The key remains present in the adapter, not filtered out of LDAP.
    assert len(list(ods.get_keys_for_zone(1))) == 1


@pytest.mark.parametrize('sql', [
    'DELETE FROM keyState WHERE type=2',
    'INSERT INTO keyState SELECT * FROM keyState WHERE type=2',
    'UPDATE keyState SET lastChange=0 WHERE type=2',
    'UPDATE keyState SET lastChange=4000000000 WHERE type=2',
    'UPDATE keyState SET state=0 WHERE type=2',
    'UPDATE keyData SET publish=0 WHERE id=1',
    'UPDATE keyData SET activeKsk=1 WHERE id=1',
    'UPDATE keyData SET activeZsk=2 WHERE id=1',
    'UPDATE keyData SET role=1 WHERE id=1',
    'UPDATE keyData SET algorithm=13 WHERE id=1',
    'UPDATE keyData SET shouldRevoke=1 WHERE id=1',
    'UPDATE hsmKey SET isRevoked=1 WHERE id=1',
])
def test_invalid_or_unrepresentable_state(ods, sql):
    add_key(ods)
    ods._db.execute(sql)
    with pytest.raises(RuntimeError):
        get_metadata(ods)


def test_unsupported_csk(ods):
    add_key(ods, role=3, active=0)
    with pytest.raises(RuntimeError, match='Unsupported ODS key role'):
        get_metadata(ods)


def test_legacy_update_is_additive(ods):
    entry = {'idnsSecKeyActivate': utc(SIGNED)}
    AbstractODSDBConnection.update_key_metadata(
        ods, entry, {'idnsSecKeyPublish': utc(PUBLISHED)})
    assert entry == {'idnsSecKeyActivate': utc(SIGNED),
                     'idnsSecKeyPublish': utc(PUBLISHED)}


@pytest.mark.parametrize('as_ldap_list', [
    'datetime', 'ldap_string', 'ldap_naive',
])
def test_preserve_history_across_state_changes(ods, as_ldap_list):
    add_key(ods, dnskey_state=1, signing_state=1)
    desired = get_metadata(ods)
    entry = {k: ([v.strftime('%Y%m%d%H%M%SZ')] if as_ldap_list == 'ldap_string'
                 else [v.replace(tzinfo=None)] if as_ldap_list == 'ldap_naive'
                 else v) for k, v in desired.items()}
    before = dict(entry)
    ods._db.execute('UPDATE keyState SET state=2, lastChange=lastChange+60')
    ods.update_key_metadata(entry, get_metadata(ods))
    assert entry == before
    ods._db.execute('UPDATE keyData SET activeZsk=0, publish=0')
    ods._db.execute('UPDATE keyState SET state=3, lastChange=lastChange+60')
    ods.update_key_metadata(entry, get_metadata(ods))
    for attr in before:
        assert entry[attr] == before[attr]
    before = dict(entry)
    ods._db.execute('UPDATE keyState SET state=0, lastChange=lastChange+60')
    ods.update_key_metadata(entry, get_metadata(ods))
    assert entry == before
    ods._db.execute('UPDATE keyData SET activeZsk=1, publish=1')
    ods._db.execute('UPDATE keyState SET state=1, lastChange=lastChange+60')
    desired = get_metadata(ods)
    ods.update_key_metadata(entry, desired)
    assert entry == desired


def test_unpublished_new_key_deferred(ods):
    add_key(ods, publish=0, active=0, dnskey_state=0, signing_state=0)
    assert ods.new_key_metadata(get_metadata(ods)) is None
    ods._db.execute('UPDATE keyData SET publish=1')
    ods._db.execute('UPDATE keyState SET state=1 WHERE type=2')
    desired = get_metadata(ods)
    assert ods.new_key_metadata(desired) == desired
    assert 'idnsSecKeyActivate' not in desired


def test_missing_hsm_row_fails_closed(ods):
    add_key(ods)
    ods._db.execute('DELETE FROM hsmKey')
    with pytest.raises(RuntimeError, match='no HSM key'):
        list(ods.get_keys_for_zone(1))
    with pytest.raises(RuntimeError, match='no HSM key'):
        ods.referenced_key_ids()


def test_future_dates_not_preserved(ods):
    add_key(ods)
    future = utc(4000000000)
    entry = {'idnsSecKeyPublish': future, 'idnsSecKeyActivate': future}
    active = get_metadata(ods)
    ods.update_key_metadata(entry, active)
    assert entry == active
    ods._db.execute('UPDATE keyData SET activeZsk=0, publish=0')
    ods._db.execute('UPDATE keyState SET state=3')
    entry = {'idnsSecKeyPublish': future, 'idnsSecKeyActivate': future}
    retired = get_metadata(ods)
    ods.update_key_metadata(entry, retired)
    assert entry == retired


def test_cross_zone_hsm_references(ods):
    add_key(ods)
    add_key(ods, key_id=2, zone=2)
    assert ods.referenced_key_ids() == {
        bytes.fromhex('%032x' % 1), bytes.fromhex('%032x' % 2)}


@pytest.mark.parametrize('first_zone', [1, 2])
def test_shared_hsm_references(ods, first_zone):
    add_key(ods, hsm_state=3)
    add_key(ods, key_id=2, zone=2, hsm_key_id=1)
    shared_ids = {bytes.fromhex('%032x' % 1)}
    assert ods.referenced_key_ids() == shared_ids

    ods._db.execute('DELETE FROM keyData WHERE zoneId=?', (first_zone,))
    assert ods.referenced_key_ids() == shared_ids

    ods._db.execute('DELETE FROM keyData')
    assert ods.referenced_key_ids() == set()
