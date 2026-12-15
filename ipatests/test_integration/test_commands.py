#
# Copyright (C) 2018  FreeIPA Contributors see COPYING for license
#
"""Misc test for 'ipa' CLI regressions
"""
from __future__ import absolute_import

import base64
import re
import os
import logging
import random
import shlex
import ssl
from itertools import chain, repeat
import sys
import textwrap
import time
import pytest
from subprocess import CalledProcessError

from cryptography.hazmat.backends import default_backend
from cryptography import x509
from datetime import datetime, timedelta

from ipalib.constants import IPAAPI_USER
from ipalib.errors import DatabaseError

from ipaplatform.paths import paths

from ipapython.dn import DN

from ipapython.certdb import get_ca_nickname

from ipatests.test_integration.base import IntegrationTest

from ipatests.pytest_ipa.integration import tasks
from ipaplatform.tasks import tasks as platform_tasks
from ipatests.create_external_ca import ExternalCA
from ipatests.test_ipalib.test_x509 import good_pkcs7, badcert
from ipapython.ipautil import realm_to_suffix, ipa_generate_password
from ipatests.test_integration.test_topology import find_segment
from ipaserver.install.installutils import realm_to_serverid
from packaging.version import parse as parse_version

logger = logging.getLogger(__name__)

# from ipaserver.masters
CONFIGURED_SERVICE = 'configuredService'
ENABLED_SERVICE = 'enabledService'
HIDDEN_SERVICE = 'hiddenService'

DIRSRV_SLEEP = 5

isrgrootx1 = (
    b'-----BEGIN CERTIFICATE-----\n'
    b'MIIFazCCA1OgAwIBAgIRAIIQz7DSQONZRGPgu2OCiwAwDQYJKoZIhvcNAQELBQAw\n'
    b'TzELMAkGA1UEBhMCVVMxKTAnBgNVBAoTIEludGVybmV0IFNlY3VyaXR5IFJlc2Vh\n'
    b'cmNoIEdyb3VwMRUwEwYDVQQDEwxJU1JHIFJvb3QgWDEwHhcNMTUwNjA0MTEwNDM4\n'
    b'WhcNMzUwNjA0MTEwNDM4WjBPMQswCQYDVQQGEwJVUzEpMCcGA1UEChMgSW50ZXJu\n'
    b'ZXQgU2VjdXJpdHkgUmVzZWFyY2ggR3JvdXAxFTATBgNVBAMTDElTUkcgUm9vdCBY\n'
    b'MTCCAiIwDQYJKoZIhvcNAQEBBQADggIPADCCAgoCggIBAK3oJHP0FDfzm54rVygc\n'
    b'h77ct984kIxuPOZXoHj3dcKi/vVqbvYATyjb3miGbESTtrFj/RQSa78f0uoxmyF+\n'
    b'0TM8ukj13Xnfs7j/EvEhmkvBioZxaUpmZmyPfjxwv60pIgbz5MDmgK7iS4+3mX6U\n'
    b'A5/TR5d8mUgjU+g4rk8Kb4Mu0UlXjIB0ttov0DiNewNwIRt18jA8+o+u3dpjq+sW\n'
    b'T8KOEUt+zwvo/7V3LvSye0rgTBIlDHCNAymg4VMk7BPZ7hm/ELNKjD+Jo2FR3qyH\n'
    b'B5T0Y3HsLuJvW5iB4YlcNHlsdu87kGJ55tukmi8mxdAQ4Q7e2RCOFvu396j3x+UC\n'
    b'B5iPNgiV5+I3lg02dZ77DnKxHZu8A/lJBdiB3QW0KtZB6awBdpUKD9jf1b0SHzUv\n'
    b'KBds0pjBqAlkd25HN7rOrFleaJ1/ctaJxQZBKT5ZPt0m9STJEadao0xAH0ahmbWn\n'
    b'OlFuhjuefXKnEgV4We0+UXgVCwOPjdAvBbI+e0ocS3MFEvzG6uBQE3xDk3SzynTn\n'
    b'jh8BCNAw1FtxNrQHusEwMFxIt4I7mKZ9YIqioymCzLq9gwQbooMDQaHWBfEbwrbw\n'
    b'qHyGO0aoSCqI3Haadr8faqU9GY/rOPNk3sgrDQoo//fb4hVC1CLQJ13hef4Y53CI\n'
    b'rU7m2Ys6xt0nUW7/vGT1M0NPAgMBAAGjQjBAMA4GA1UdDwEB/wQEAwIBBjAPBgNV\n'
    b'HRMBAf8EBTADAQH/MB0GA1UdDgQWBBR5tFnme7bl5AFzgAiIyBpY9umbbjANBgkq\n'
    b'hkiG9w0BAQsFAAOCAgEAVR9YqbyyqFDQDLHYGmkgJykIrGF1XIpu+ILlaS/V9lZL\n'
    b'ubhzEFnTIZd+50xx+7LSYK05qAvqFyFWhfFQDlnrzuBZ6brJFe+GnY+EgPbk6ZGQ\n'
    b'3BebYhtF8GaV0nxvwuo77x/Py9auJ/GpsMiu/X1+mvoiBOv/2X/qkSsisRcOj/KK\n'
    b'NFtY2PwByVS5uCbMiogziUwthDyC3+6WVwW6LLv3xLfHTjuCvjHIInNzktHCgKQ5\n'
    b'ORAzI4JMPJ+GslWYHb4phowim57iaztXOoJwTdwJx4nLCgdNbOhdjsnvzqvHu7Ur\n'
    b'TkXWStAmzOVyyghqpZXjFaH3pO3JLF+l+/+sKAIuvtd7u+Nxe5AW0wdeRlN8NwdC\n'
    b'jNPElpzVmbUq4JUagEiuTDkHzsxHpFKVK7q4+63SM1N95R1NbdWhscdCb+ZAJzVc\n'
    b'oyi3B43njTOQ5yOf+1CceWxG1bQVs5ZufpsMljq4Ui0/1lvh+wjChP4kqKOJ2qxq\n'
    b'4RgqsahDYVvTH9w7jXbyLeiNdd8XM2w9U/t7y0Ff/9yi0GE44Za4rF2LN9d11TPA\n'
    b'mRGunUHBcnWEvgJBQl9nJEiU0Zsnvgc/ubhPgXRR4Xq37Z0j4r7g1SgEEzwxA57d\n'
    b'emyPxgcYxn/eR44/KJ4EBs+lVDR3veyJm+kXQ99b21/+jh5Xos1AnX5iItreGCc=\n'
    b'-----END CERTIFICATE-----\n'
)
isrgrootx1_nick = 'CN=ISRG Root X1,O=Internet Security Research Group,C=US'

# This sub-CA expires on March 12, 2027 and will need to be replaced
# after this date. Otherwise TestIPACommand::test_cacert_manage fails.
letsencryptauthorityr12 = (
    b'-----BEGIN CERTIFICATE-----\n'
    b'MIIFBjCCAu6gAwIBAgIRAMISMktwqbSRcdxA9+KFJjwwDQYJKoZIhvcNAQELBQAw\n'
    b'TzELMAkGA1UEBhMCVVMxKTAnBgNVBAoTIEludGVybmV0IFNlY3VyaXR5IFJlc2Vh\n'
    b'cmNoIEdyb3VwMRUwEwYDVQQDEwxJU1JHIFJvb3QgWDEwHhcNMjQwMzEzMDAwMDAw\n'
    b'WhcNMjcwMzEyMjM1OTU5WjAzMQswCQYDVQQGEwJVUzEWMBQGA1UEChMNTGV0J3Mg\n'
    b'RW5jcnlwdDEMMAoGA1UEAxMDUjEyMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIB\n'
    b'CgKCAQEA2pgodK2+lP474B7i5Ut1qywSf+2nAzJ+Npfs6DGPpRONC5kuHs0BUT1M\n'
    b'5ShuCVUxqqUiXXL0LQfCTUA83wEjuXg39RplMjTmhnGdBO+ECFu9AhqZ66YBAJpz\n'
    b'kG2Pogeg0JfT2kVhgTU9FPnEwF9q3AuWGrCf4yrqvSrWmMebcas7dA8827JgvlpL\n'
    b'Thjp2ypzXIlhZZ7+7Tymy05v5J75AEaz/xlNKmOzjmbGGIVwx1Blbzt05UiDDwhY\n'
    b'XS0jnV6j/ujbAKHS9OMZTfLuevYnnuXNnC2i8n+cF63vEzc50bTILEHWhsDp7CH4\n'
    b'WRt/uTp8n1wBnWIEwii9Cq08yhDsGwIDAQABo4H4MIH1MA4GA1UdDwEB/wQEAwIB\n'
    b'hjAdBgNVHSUEFjAUBggrBgEFBQcDAgYIKwYBBQUHAwEwEgYDVR0TAQH/BAgwBgEB\n'
    b'/wIBADAdBgNVHQ4EFgQUALUp8i2ObzHom0yteD763OkM0dIwHwYDVR0jBBgwFoAU\n'
    b'ebRZ5nu25eQBc4AIiMgaWPbpm24wMgYIKwYBBQUHAQEEJjAkMCIGCCsGAQUFBzAC\n'
    b'hhZodHRwOi8veDEuaS5sZW5jci5vcmcvMBMGA1UdIAQMMAowCAYGZ4EMAQIBMCcG\n'
    b'A1UdHwQgMB4wHKAaoBiGFmh0dHA6Ly94MS5jLmxlbmNyLm9yZy8wDQYJKoZIhvcN\n'
    b'AQELBQADggIBAI910AnPanZIZTKS3rVEyIV29BWEjAK/duuz8eL5boSoVpHhkkv3\n'
    b'4eoAeEiPdZLj5EZ7G2ArIK+gzhTlRQ1q4FKGpPPaFBSpqV/xbUb5UlAXQOnkHn3m\n'
    b'FVj+qYv87/WeY+Bm4sN3Ox8BhyaU7UAQ3LeZ7N1X01xxQe4wIAAE3JVLUCiHmZL+\n'
    b'qoCUtgYIFPgcg350QMUIWgxPXNGEncT921ne7nluI02V8pLUmClqXOsCwULw+PVO\n'
    b'ZCB7qOMxxMBoCUeL2Ll4oMpOSr5pJCpLN3tRA2s6P1KLs9TSrVhOk+7LX28NMUlI\n'
    b'usQ/nxLJID0RhAeFtPjyOCOscQBA53+NRjSCak7P4A5jX7ppmkcJECL+S0i3kXVU\n'
    b'y5Me5BbrU8973jZNv/ax6+ZK6TM8jWmimL6of6OrX7ZU6E2WqazzsFrLG3o2kySb\n'
    b'zlhSgJ81Cl4tv3SbYiYXnJExKQvzf83DYotox3f0fwv7xln1A2ZLplCb0O+l/AK0\n'
    b'YE0DS2FPxSAHi0iwMfW2nNHJrXcY3LLHD77gRgje4Eveubi2xxa+Nmk/hmhLdIET\n'
    b'iVDFanoCrMVIpQ59XWHkzdFmoHXHBV7oibVjGSO7ULSQ7MJ1Nz51phuDJSgAIU7A\n'
    b'0zrLnOrAj/dfrlEWRhCvAgbuwLZX1A2sjNjXoPOHbsPiy+lO1KF8/XY7\n'
    b'-----END CERTIFICATE-----\n'
)
le_r12_nick = "CN=R12,O=Let's Encrypt,C=US"

# Certificates for reproducing duplicate ipaCertSubject values.
# The trick to creating the second intermediate is for the validity
# period to be different. In this case the second CA certificate
# was issued 3 years+1day after the original.
originalsubjectchain = (
    b'-----BEGIN CERTIFICATE-----\n'
    b'MIIDcjCCAlqgAwIBAgICEAAwDQYJKoZIhvcNAQELBQAwRDEeMBwGA1UECgwVQ2Vy\n'
    b'dGlmaWNhdGUgU2hhY2sgTHRkMSIwIAYDVQQDDBlDZXJ0aWZpY2F0ZSBTaGFjayBS\n'
    b'b290IENBMB4XDTIxMDgwNzE4MDQyNloXDTQxMDgwMTE4MDQyNlowTDEeMBwGA1UE\n'
    b'CgwVQ2VydGlmaWNhdGUgU2hhY2sgTHRkMSowKAYDVQQDDCFDZXJ0aWZpY2F0ZSBT\n'
    b'aGFjayBJbnRlcm1lZGlhdGUgQ0EwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEK\n'
    b'AoIBAQC2RNo7atuVWC/6tDCGforNFvvSFdUwqHxltFmg61i2hmdHAjTaYI1ZJdgB\n'
    b'y7ApGc8RYc7tfaNrUNA8Chd/9Cu4eW2KuTnAozxytXQneNXloK2xb9iLIhETa1FC\n'
    b'Hw5BbrmJSWjiVYQsM6bzeiFsKJs4qnP1T9iFHuqmggTtCTPajoYhn6ZKfK3pmB8P\n'
    b'6XRcp5O9vUhNHJWdpuUjOL32fsBEpV0vKWlsemqDhJrhzj3+YCKt6xrSdpK64HUW\n'
    b'Kf3YM/K4G6vU5M8DgSFex6T1u2vCsQYJ4Mv8LVCho8awTZoBsimy1tiM0V7GmmBE\n'
    b'0Uck/U0381NBpNYdv7eyF682SbihAgMBAAGjZjBkMB0GA1UdDgQWBBTtHQCp1dBF\n'
    b'ypsegtWcXhXDdopIgDAfBgNVHSMEGDAWgBRJuz/14J1ZXqvpOuikJJ62NtuiGTAS\n'
    b'BgNVHRMBAf8ECDAGAQH/AgEBMA4GA1UdDwEB/wQEAwIBhjANBgkqhkiG9w0BAQsF\n'
    b'AAOCAQEAkCBm6u+k/x4QoqqwOJvy8sjq7bUCh73qNPAFlqVSSB8UdCyu21EaXCj8\n'
    b'dbZa3GNRGk6JACTEUVQ1SD8SkC1E1/IWuEzYOKOP6FmTFbC4V5zU9LAnGFJapS6Q\n'
    b'CGwU2F44oflBbfOodFznqKPPuENX0gmm4ddvoT915WUOvVLKLuVujkU/ffGKAc8U\n'
    b'RxRIJ3W2Ybjs9ANg7JqB3Ny8i5QAGHzjRVwU+IgTrJCYPS2DrRYtN3glKBTlyKyR\n'
    b'xMy0PVKwVo/ItDO3fZ0fsAiIO+4pI51A0lFge5Bg/DzsotZxcWhdTelWjYI9JNca\n'
    b'y2GPzV1wlxK+ui1uLCWEvKbPtaCfeQ==\n'
    b'-----END CERTIFICATE-----\n'
    b'-----BEGIN CERTIFICATE-----\n'
    b'MIIDeTCCAmGgAwIBAgIUUbo+eGRT5jiS2eIoEzRhXaUx4gwwDQYJKoZIhvcNAQEL\n'
    b'BQAwRDEeMBwGA1UECgwVQ2VydGlmaWNhdGUgU2hhY2sgTHRkMSIwIAYDVQQDDBlD\n'
    b'ZXJ0aWZpY2F0ZSBTaGFjayBSb290IENBMB4XDTIxMDgwNzE4MDQyNloXDTQxMDgw\n'
    b'MjE4MDQyNlowRDEeMBwGA1UECgwVQ2VydGlmaWNhdGUgU2hhY2sgTHRkMSIwIAYD\n'
    b'VQQDDBlDZXJ0aWZpY2F0ZSBTaGFjayBSb290IENBMIIBIjANBgkqhkiG9w0BAQEF\n'
    b'AAOCAQ8AMIIBCgKCAQEArh41PPmI6rg7nz3cRqsbCqGgD3+vAD4DNs/Cnp+vhM//\n'
    b'7Di8FuMoyyLDpD+RdT/Vkvh2Xhp+OcjYSFLX8xeFRy0blfzel2Tq7PiD83BwewsG\n'
    b'BOarlhkbQGxlGxkr4Fi6z0kNNAfbE2ZzBIs4XSppm7xl4YJyLQD0FkzdrU+zrZuK\n'
    b'3ELQzk3UWfSSrnbYABY2LBgkny5m7y/kJOMyqn+/T1CUthXD3OpGtyQm2kuEooDZ\n'
    b'xP1eq30gS8oGYAw2nR/8vJPuyeZaMxM4eNLuc35uq8/6pI+xNEpzGt7xAk1ul/xc\n'
    b'ewOY2kjh4KJCNK/nCjALzxqhNRHhnH8bA6xtOcgdBwIDAQABo2MwYTAdBgNVHQ4E\n'
    b'FgQUSbs/9eCdWV6r6TropCSetjbbohkwHwYDVR0jBBgwFoAUSbs/9eCdWV6r6Tro\n'
    b'pCSetjbbohkwDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMCAYYwDQYJKoZI\n'
    b'hvcNAQELBQADggEBAC35stv/1WZhWblRTZP3XHhH0usHRGTUY7zNSrgS5sb3ERsf\n'
    b'hgbmFbomra5jKaBqffToOZKLEo+n3tfIPokus35NUQn7ox/6qPp0rJEK8dfLx9jA\n'
    b'0VTqREbgaAf5xLaX874++OTiM1sPVYG3Egsb1A/YCtDek8mZkKk21g+DZlFMOSDl\n'
    b'Hw+c3gZUnv6bIT8P09z+9yca2Lvg/dpj2ln3PbOykXzwuGSoNxjUt2OSdCbwyN+f\n'
    b'hO4NFtDvx74Ggi5bcTrz0ZKO6g8SQotii7cSKAdpIWDpXl8cfsK3SRbkCsg+Fg1S\n'
    b'kMJEFyDEkKu8Qe6zwKXIAoeKULLO6ADgFVH9CmM=\n'
    b'-----END CERTIFICATE-----\n'
)
interm_nick = "CN=Certificate Shack Intermediate CA,O=Certificate Shack Ltd"
intermediate_serial = "4096"

duplicatesubject = (
    b'-----BEGIN CERTIFICATE-----\n'
    b'MIIDcjCCAlqgAwIBAgICEAEwDQYJKoZIhvcNAQELBQAwRDEeMBwGA1UECgwVQ2Vy\n'
    b'dGlmaWNhdGUgU2hhY2sgTHRkMSIwIAYDVQQDDBlDZXJ0aWZpY2F0ZSBTaGFjayBS\n'
    b'b290IENBMB4XDTI0MDgwODE4MDQyNloXDTQ0MDgwMjE4MDQyNlowTDEeMBwGA1UE\n'
    b'CgwVQ2VydGlmaWNhdGUgU2hhY2sgTHRkMSowKAYDVQQDDCFDZXJ0aWZpY2F0ZSBT\n'
    b'aGFjayBJbnRlcm1lZGlhdGUgQ0EwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEK\n'
    b'AoIBAQCzUmUBEO/w1wslS8H304/qfsbeIJX0C5Tm8K2H9JXoauFFej1GZoHqeE+x\n'
    b'YQvSMuMFcKks3ps9+9yVKuBPtMwbmXsqwlQXORU8DuKhtRzKIOj7nEGw6AQIsfkG\n'
    b'Q4DjD1ytXliyM7vVfxYD+P1CFDK4NR+K1JLdi3WkYOdCelOQMwNspN/ebiqvwonl\n'
    b'2asQ6+a13Y0ln1AdrLBvqtR5Z+Gq5+tiC5tA+LKea0e3neQGKjfp/BNPJ+ooNHPR\n'
    b'86iKDjBKAabvfrHLG2t6oo9+N4xRBGtPYQh9LOQPZ4OedciCo1s2zs+F+4/6co6T\n'
    b'DsbQt7NJKQ3BJKosvZBhC62lc4evAgMBAAGjZjBkMB0GA1UdDgQWBBTvALT5i2gq\n'
    b'8yq2Uh8lZGgMoKVClzAfBgNVHSMEGDAWgBRJuz/14J1ZXqvpOuikJJ62NtuiGTAS\n'
    b'BgNVHRMBAf8ECDAGAQH/AgEBMA4GA1UdDwEB/wQEAwIBhjANBgkqhkiG9w0BAQsF\n'
    b'AAOCAQEAVjx1aGNK08/Nhf0JYMxMb9Dqg5m7LNOVBs1jurPtwS3uN+84997GRqIQ\n'
    b'i+gp/tQVF2YT/RAmt+X0aDLFiSkBcOk87zoFRkR7PZrhhtPo6pSVMN7ngD4/dmp9\n'
    b'ESbiI8+iF5ZxqI7c3o2N/LtZpi+hWSCJ/xwbOl05jpNQ6ddl+UzDpJ0oNsyndiJA\n'
    b'yciaCvluK027J4xNym166lqwm6CqiOkm8R/G6NJrEH2Xs5XBCyfeH9V0pkXDbrUe\n'
    b'Ldqc9ys7l7/MGZi6Qg2nA7J8ErCkrI6eZOocJktSF6SRfXd1NqiqCiNZZQjD6XKZ\n'
    b'4fMKTKPX6Q2k10iriAIn4RgVjzM05A==\n'
    b'-----END CERTIFICATE-----\n'
)
duplicate_serial = "4097"

x509_cert = (
    b'MIIDNjCCAh6gAwIBAgIBDzANBgkqhkiG9w0BAQsFADAsMR0wGwYDVQQKDBRFeGFtcGx'
    b'lIE9yZ2FuaXphdGlvbjELMAkGA1UEAwwCQ0EwHhcNMjAxMTEzMTQxNzM3WhcNMjExMT'
    b'EzMTQxNzM3WjA5MR0wGwYDVQQKDBRFeGFtcGxlIE9yZ2FuaXphdGlvbjEYMBYGA1UEA'
    b'wwPY2xpZW50LmlwYS50ZXN0MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA'
    b'xDbnMaPtDvwi7PRysBExSIIegDeilsUpXNrfRzPnlwFEkQou/fOR8VIHbOFlb4WjShh'
    b'7bqprsTBTeD3wvdObB3bWAv2GROkmLFWAU1ry7GYObE1dtNvNGp0hYJsgkGoWgy5hO1'
    b'Zjp67lfkR02TJoSiiciEt4EkvFpKmLmEM5+5ShVm5YMjBIrT4DZsgk0IfUVvu2Ocb3s'
    b'NaJuUhK7BEF6R8tRFZC+yI/kBCvZESaq69yljVdVI4ky4Zx4NnoQK7PdledIFvRZftZ'
    b'hKTWohaihj9szaxwfKUT6FMMRGZ+0CehqeLNdDmRK1zz7HQHF3fFYtiGwjKHs3/ogpc'
    b'J5d7DmQIDAQABo1YwVDBSBgNVHR8ESzBJMEegRaBDhkFmaWxlOi8vL2hvbWUvcmVtb3'
    b'RlL2ZyZW5hdWQvZnJlZWlwYS9zcmMvZnJlZWlwYS10b29scy9wa2kvY2ExLmNybDANB'
    b'gkqhkiG9w0BAQsFAAOCAQEAAc7zG0FoL7gYWuKibInAzlCNIWQdDue0ZAslf1z6CNZz'
    b'B3yN+4JOCQh6D7ostc1Ugo7BA+Mah2EgDvAVE1GgCZfNE0g1XjOaOHCBss7n/XBUS1O'
    b'C/ktBcbd+dTC8kb9W1cWgQepRxg3WNovpH7LraMrRU4C0j3kfvmw1qh2I7bJaO0bzf7'
    b'56zAK1F3AlUQuQakN6n7KE7Uo4TSsq3FDAfKua4HUQTMVPVNp/iWXDDfh7IWPVhfcua'
    b'u2gHbFIrWHYcirbQaPlJG/u9Nelhzl0/Ky5awrbuUwFS8iWz+0BjWjjT8a7eWeI2VXV'
    b'CkiAKgKpnAlT/DaoYtj0H8WohHi73g=='
)


class TestIPACommand(IntegrationTest):
    """
    A lot of commands can be executed against a single IPA installation
    so provide a generic class to execute one-off commands that need to be
    tested without having to fire up a full server to run one command.
    """
    topology = 'line'
    num_replicas = 1
    num_clients = 1

    @pytest.fixture
    def expire_password(self):
        """
        Fixture to expire a user's password far into the future past
        2038, then revert time back.
        """
        hosts = dict()

        def _expire_password(host):
            hosts['host'] = host
            tasks.move_date(host, 'stop', '+20Years')
            host.run_command(
                ['ipactl', 'restart', '--ignore-service-failures']
            )

        yield _expire_password

        host = hosts.pop('host')
        # Prior to uninstall remove all the cert tracking to prevent
        # errors from certmonger trying to check the status of certs
        # that don't matter because we are uninstalling.
        host.run_command(['systemctl', 'stop', 'certmonger'])
        # Important: run_command with a str argument is able to
        # perform shell expansion but run_command with a list of
        # arguments is not
        host.run_command('rm -fv ' + paths.CERTMONGER_REQUESTS_DIR + '*')
        tasks.uninstall_master(host)
        tasks.move_date(host, 'start', '-20Years')

    @pytest.fixture
    def pwpolicy_global(self):
        """Fixture to change global password history policy and reset it"""
        tasks.kinit_admin(self.master)
        self.master.run_command(
            ["ipa", "pwpolicy-mod", "--history=5", "--minlife=0"],
        )
        yield
        self.master.run_command(
            ["ipa", "pwpolicy-mod", "--history=0", "--minlife=1"],
        )

    def get_cert_base64(self, host, path):
        """Retrieve cert and return content as single line, base64 encoded
        """
        cacrt = host.get_file_contents(path, encoding='ascii')
        cader = ssl.PEM_cert_to_DER_cert(cacrt)
        return base64.b64encode(cader).decode('ascii')

    def test_aes_sha_kerberos_enctypes(self):
        """Test AES SHA 256 and 384 Kerberos enctypes enabled

        AES SHA 256 and 384-bit enctypes supported by MIT kerberos but
        was not enabled in IPA. This test is to check if these types are
        enabled.

        related: https://codeberg.org/freeipa/freeipa/issues/8110
        """
        tasks.kinit_admin(self.master)
        dn = DN(("cn", self.master.domain.realm), ("cn", "kerberos"),
                realm_to_suffix(self.master.domain.realm))
        result = tasks.ldapsearch_dm(self.master, str(dn),
                                     ["krbSupportedEncSaltTypes"],
                                     scope="base")
        assert "aes128-sha2:normal" in result.stdout_text
        assert "aes128-sha2:special" in result.stdout_text
        assert "aes256-sha2:normal" in result.stdout_text
        assert "aes256-sha2:special" in result.stdout_text

    def test_certmap_match_issue7520(self):
        # https://codeberg.org/freeipa/freeipa/issues/7520
        tasks.kinit_admin(self.master)
        result = self.master.run_command(
            ['ipa', 'certmap-match', paths.IPA_CA_CRT],
            raiseonerr=False
        )
        assert result.returncode == 1
        assert not result.stderr_text
        assert "0 users matched" in result.stdout_text

        cab64 = self.get_cert_base64(self.master, paths.IPA_CA_CRT)
        result = self.master.run_command(
            ['ipa', 'certmap-match', '--certificate', cab64],
            raiseonerr=False
        )
        assert result.returncode == 1
        assert not result.stderr_text
        assert "0 users matched" in result.stdout_text

    def test_cert_find_issue7520(self):
        # https://codeberg.org/freeipa/freeipa/issues/7520
        tasks.kinit_admin(self.master)
        subject = 'CN=Certificate Authority,O={}'.format(
            self.master.domain.realm)

        # by cert file
        result = self.master.run_command(
            ['ipa', 'cert-find', '--file', paths.IPA_CA_CRT]
        )
        assert subject in result.stdout_text
        assert '1 certificate matched' in result.stdout_text

        # by base64 cert
        cab64 = self.get_cert_base64(self.master, paths.IPA_CA_CRT)
        result = self.master.run_command(
            ['ipa', 'cert-find', '--certificate', cab64]
        )
        assert subject in result.stdout_text
        assert '1 certificate matched' in result.stdout_text

    def test_cert_find_issue9837(self):
        # https://codeberg.org/freeipa/freeipa/issues/9837
        user = 'testuser'
        password = 'Secret123'
        testview = 'testview'

        tasks.create_active_user(self.master, user, password)
        tasks.kinit_admin(self.master)

        self.master.run_command(
            ['ipa', 'idview-add', testview]
        )
        self.master.run_command(
            ['ipa', 'idoverrideuser-add', testview, user]
        )
        self.master.run_command(
            ['ipa', 'idoverrideuser-mod', testview, user,
             '--certificate', x509_cert]
        )
        result = self.master.run_command(
            ['ipa', 'cert-find', '--certificate', x509_cert]
        )
        assert '1 certificate matched' in result.stdout_text
        self.master.run_command(['ipa', 'user-del', user])

    def test_add_permission_failure_issue5923(self):
        # https://codeberg.org/freeipa/freeipa/issues/5923
        # error response used to contain bytes instead of text

        tasks.kinit_admin(self.master)
        # neither privilege nor permission exists
        result = self.master.run_command(
            ["ipa", "privilege-add-permission", "loc",
             "--permission='System: Show IPA Locations"],
            raiseonerr=False
        )
        assert result.returncode == 2
        err = result.stderr_text.strip()
        assert err == "ipa: ERROR: loc: privilege not found"
        # add privilege
        result = self.master.run_command(
            ["ipa", "privilege-add", "loc"],
        )
        assert 'Added privilege "loc"' in result.stdout_text
        # permission is still missing
        result = self.master.run_command(
            ["ipa", "privilege-add-permission", "loc",
             "--permission='System: Show IPA Locations"],
            raiseonerr=False
        )
        assert result.returncode == 1
        assert "Number of permissions added 0" in result.stdout_text

    def test_selfservice_mod_no_attrs_or_permissions_all(self):
        """selfservice-mod --all with no --attrs or --permissions fails.

        When selfservice-mod is invoked with only --all and neither --attrs
        nor --permissions is supplied, the CLI has no modifications to apply
        and must return a non-zero exit code with an appropriate error message.
        """
        entry = 'test_selfservice_mod_all'
        tasks.kinit_admin(self.master)
        self.master.run_command(
            ['ipa', 'selfservice-add', entry,
             '--attrs=l', '--permissions=write']
        )
        try:
            result = self.master.run_command(
                ['ipa', 'selfservice-mod', entry, '--all'],
                stdin_text='\n',
                raiseonerr=False,
            )
            assert result.returncode != 0
            assert 'no modifications to be performed' in result.stderr_text
        finally:
            self.master.run_command(
                ['ipa', 'selfservice-del', entry],
                raiseonerr=False,
            )

    def test_selfservice_mod_no_attrs_or_permissions_raw(self):
        """selfservice-mod --raw with no --attrs or --permissions fails.

        When selfservice-mod is invoked with only --raw and neither --attrs
        nor --permissions is supplied, the CLI has no modifications to apply
        and must return a non-zero exit code with an appropriate error message.
        """
        entry = 'test_selfservice_mod_raw'
        tasks.kinit_admin(self.master)
        self.master.run_command(
            ['ipa', 'selfservice-add', entry,
             '--attrs=l', '--permissions=write']
        )
        try:
            result = self.master.run_command(
                ['ipa', 'selfservice-mod', entry, '--raw'],
                stdin_text='\n',
                raiseonerr=False,
            )
            assert result.returncode != 0
            assert 'no modifications to be performed' in result.stderr_text
        finally:
            self.master.run_command(
                ['ipa', 'selfservice-del', entry],
                raiseonerr=False,
            )

    def test_change_sysaccount_password_issue7561(self):
        sysuser = 'system'
        original_passwd = 'Secret123'
        new_passwd = 'userPasswd123'

        master = self.master

        base_dn = str(master.domain.basedn)
        entry_ldif = textwrap.dedent("""
            dn: uid={sysuser},cn=sysaccounts,cn=etc,{base_dn}
            changetype: add
            objectclass: account
            objectclass: simplesecurityobject
            uid: {sysuser}
            userPassword: {original_passwd}
            passwordExpirationTime: 20380119031407Z
            nsIdleTimeout: 0
        """).format(
            base_dn=base_dn,
            original_passwd=original_passwd,
            sysuser=sysuser)
        tasks.ldapmodify_dm(master, entry_ldif)

        tasks.ldappasswd_sysaccount_change(sysuser, original_passwd,
                                           new_passwd, master)

    def test_user_add_password_expiration_bounded_by_policy(self):
        """user-add with --password and an explicit --password-expiration.

        The ipa-pwd-extop DS plugin must:
          * store a single value of the single-valued krbPasswordExpiration
            attribute (it used to append a second, policy-derived value on add,
            failing the operation with a schema violation), and
          * honor an explicitly requested expiration but bound it by the
            effective password policy: within policy it is stored verbatim,
            beyond it the operation is rejected with a constraint violation
            instead of being silently capped, so a password never outlives
            policy.
        """
        master = self.master
        tasks.kinit_admin(master)
        base_dn = str(master.domain.basedn)

        # Effective global policy maximum password lifetime, in seconds
        # (krbMaxPwdLife is stored in seconds; 0 means "never expire").
        result = master.run_command(['ipa', 'pwpolicy-show', '--raw'])
        match = re.search(r'krbmaxpwdlife:\s*(\d+)', result.stdout_text)
        max_life_secs = int(match.group(1)) if match else 0

        def add_user(user, exp_dt):
            master.run_command(
                ['ipa', 'user-add', user, '--first', user, '--last', user,
                 '--password', '--password-expiration',
                 exp_dt.strftime('%Y%m%d%H%M%SZ')],
                stdin_text='Secret123\nSecret123\n')

        def stored_expirations(user):
            result = tasks.ldapsearch_dm(
                master,
                'uid={user},cn=users,cn=accounts,{base_dn}'.format(
                    user=user, base_dn=base_dn),
                ['krbpasswordexpiration'],
                scope='base')
            values = re.findall(r'krbpasswordexpiration: (\S+)',
                                result.stdout_text.lower())
            return [datetime.strptime(v.strip().upper(), '%Y%m%d%H%M%SZ')
                    for v in values]

        # A request comfortably within policy must be honored verbatim.
        within_user = 'pwdexpwithin'
        if max_life_secs:
            within_delta = timedelta(seconds=min(max_life_secs // 2, 86400))
        else:
            within_delta = timedelta(days=1)
        requested = datetime.utcnow() + within_delta
        # second precision only: krbPasswordExpiration has no sub-second part
        requested = requested.replace(microsecond=0)
        try:
            add_user(within_user, requested)
            stored = stored_expirations(within_user)
            assert len(stored) == 1, (
                'krbPasswordExpiration must be single-valued, got %r' % stored)
            assert abs((stored[0] - requested).total_seconds()) < 120, (
                'within-policy request %s not honored, stored %s'
                % (requested, stored[0]))
        finally:
            master.run_command(['ipa', 'user-del', within_user],
                               raiseonerr=False)

        # A request far beyond policy must be rejected, not silently capped
        # (only meaningful when the policy actually sets a maximum lifetime).
        if max_life_secs:
            over_user = 'pwdexpover'
            requested = (datetime.utcnow()
                         + timedelta(seconds=max_life_secs)
                         + timedelta(days=3650))
            requested = requested.replace(microsecond=0)
            try:
                cmd = master.run_command(
                    ['ipa', 'user-add', over_user,
                     '--first', over_user, '--last', over_user,
                     '--password', '--password-expiration',
                     requested.strftime('%Y%m%d%H%M%SZ')],
                    stdin_text='Secret123\nSecret123\n', raiseonerr=False)
                assert cmd.returncode != 0, (
                    'beyond-policy request was accepted, exit code 0')
                assert 'Constraint violation' in cmd.stderr_text, (
                    'beyond-policy request did not fail with a constraint '
                    'violation: %s' % cmd.stderr_text)
                result = master.run_command(['ipa', 'user-show', over_user],
                                            raiseonerr=False)
                assert result.returncode != 0, (
                    'user was created despite the rejected expiration')
            finally:
                master.run_command(['ipa', 'user-del', over_user],
                                   raiseonerr=False)

        # The same rejection must apply to a user created without a
        # password: ipapwd_pre_add() used to return before the policy
        # check when the entry carried no userPassword, storing the
        # beyond-policy expiration verbatim while an expiration-only
        # modify of the same entry would be rejected.
        if max_life_secs:
            nopw_user = 'pwdexpnopw'
            requested = (datetime.utcnow()
                         + timedelta(seconds=max_life_secs)
                         + timedelta(days=3650)).replace(microsecond=0)
            try:
                cmd = master.run_command(
                    ['ipa', 'user-add', nopw_user,
                     '--first', nopw_user, '--last', nopw_user,
                     '--password-expiration',
                     requested.strftime('%Y%m%d%H%M%SZ')], raiseonerr=False)
                assert cmd.returncode != 0, (
                    'beyond-policy request without a password was accepted,'
                    ' exit code 0')
                assert 'Constraint violation' in cmd.stderr_text, (
                    'beyond-policy request without a password did not fail '
                    'with a constraint violation: %s' % cmd.stderr_text)
                result = master.run_command(['ipa', 'user-show', nopw_user],
                                            raiseonerr=False)
                assert result.returncode != 0, (
                    'user was created despite the rejected expiration')
            finally:
                master.run_command(['ipa', 'user-del', nopw_user],
                                   raiseonerr=False)

    def test_user_mod_password_expiration_bounded_by_policy(self):
        """user-mod setting --password-expiration without a password change.

        A krbPasswordExpiration set on an existing entry is an explicit
        request and must be handled consistently whether or not the
        password changes: honored verbatim within the effective password
        policy, rejected with a constraint violation beyond it. The
        ipa-pwd-extop DS plugin previously enforced policy on the
        expiration only when a password change occurred, and silently
        rewrote or capped it instead of reporting an error.
        """
        master = self.master
        tasks.kinit_admin(master)
        base_dn = str(master.domain.basedn)

        result = master.run_command(['ipa', 'pwpolicy-show', '--raw'])
        match = re.search(r'krbmaxpwdlife:\s*(\d+)', result.stdout_text)
        max_life_secs = int(match.group(1)) if match else 0

        def stored_expirations(user):
            result = tasks.ldapsearch_dm(
                master,
                'uid={user},cn=users,cn=accounts,{base_dn}'.format(
                    user=user, base_dn=base_dn),
                ['krbpasswordexpiration'],
                scope='base')
            values = re.findall(r'krbpasswordexpiration: (\S+)',
                                result.stdout_text.lower())
            return [datetime.strptime(v.strip().upper(), '%Y%m%d%H%M%SZ')
                    for v in values]

        user = 'pwdexpmod'
        master.run_command(['ipa', 'user-add', user,
                            '--first', user, '--last', user])
        try:
            # An expiration within policy must be honored verbatim.
            if max_life_secs:
                within_delta = timedelta(seconds=min(max_life_secs // 2,
                                                     86400))
            else:
                within_delta = timedelta(days=1)
            requested = (datetime.utcnow() + within_delta).replace(
                microsecond=0)
            within_requested = requested
            master.run_command(['ipa', 'user-mod', user,
                                '--password-expiration',
                                requested.strftime('%Y%m%d%H%M%SZ')])
            stored = stored_expirations(user)
            assert len(stored) == 1, (
                'krbPasswordExpiration must be single-valued, got %r' % stored)
            assert abs((stored[0] - requested).total_seconds()) < 120, (
                'within-policy request %s not honored, stored %s'
                % (requested, stored[0]))

            # An expiration far beyond policy must be rejected, not
            # silently capped (only meaningful when the policy sets a
            # maximum lifetime).
            if max_life_secs:
                requested = (datetime.utcnow()
                             + timedelta(seconds=max_life_secs)
                             + timedelta(days=3650)).replace(microsecond=0)
                cmd = master.run_command(
                    ['ipa', 'user-mod', user,
                     '--password-expiration',
                     requested.strftime('%Y%m%d%H%M%SZ')], raiseonerr=False)
                assert cmd.returncode != 0, (
                    'beyond-policy request was accepted, exit code 0')
                assert 'Constraint violation' in cmd.stderr_text, (
                    'beyond-policy request did not fail with a constraint '
                    'violation: %s' % cmd.stderr_text)
                stored = stored_expirations(user)
                assert len(stored) == 1, (
                    'krbPasswordExpiration must be single-valued, got %r'
                    % stored)
                assert abs((stored[0] - within_requested).total_seconds()) \
                    < 120, (
                        'rejected request overwrote the stored expiration')

            # The same request with a simultaneous password change must
            # behave identically: honored within policy, rejected beyond.
            if max_life_secs:
                requested = (datetime.utcnow()
                             + timedelta(seconds=min(max_life_secs // 2,
                                                     86400))).replace(
                                                         microsecond=0)
                master.run_command(
                    ['ipa', 'user-mod', user, '--password',
                     '--password-expiration',
                     requested.strftime('%Y%m%d%H%M%SZ')],
                    stdin_text='Secret123\nSecret123\n')
                stored = stored_expirations(user)
                assert len(stored) == 1, (
                    'krbPasswordExpiration must be single-valued, got %r'
                    % stored)
                assert abs((stored[0] - requested).total_seconds()) < 120, (
                    'within-policy request %s not honored together with a '
                    'password change, stored %s' % (requested, stored[0]))

                requested = (datetime.utcnow()
                             + timedelta(seconds=max_life_secs)
                             + timedelta(days=3650)).replace(microsecond=0)
                cmd = master.run_command(
                    ['ipa', 'user-mod', user, '--password',
                     '--password-expiration',
                     requested.strftime('%Y%m%d%H%M%SZ')],
                    stdin_text='Secret123\nSecret123\n', raiseonerr=False)
                assert cmd.returncode != 0, (
                    'beyond-policy request with password change was '
                    'accepted, exit code 0')
                assert 'Constraint violation' in cmd.stderr_text, (
                    'beyond-policy request with password change did not '
                    'fail with a constraint violation: %s' % cmd.stderr_text)

            # The policy limit must be anchored at the password's own
            # krbLastPwdChange, not the current time: an old password
            # must not be extendable past lastchange + krbMaxPwdLife by
            # an expiration-only modify. Age the password by writing a
            # lastchange far in the past directly (no password change,
            # so no expiration rewrite happens), then request a far
            # future expiration and check it is rejected.
            if max_life_secs:
                aged_user = 'pwdexpaged'
                master.run_command(['ipa', 'user-add', aged_user,
                                    '--first', aged_user, '--last',
                                    aged_user])
                try:
                    old_lastchange = (
                        datetime.utcnow() - timedelta(days=180)
                    ).replace(microsecond=0)
                    user_dn = ('uid={user},cn=users,cn=accounts,{base_dn}'
                               .format(user=aged_user, base_dn=base_dn))
                    ldif = textwrap.dedent("""
                        dn: {dn}
                        changetype: modify
                        replace: krbLastPwdChange
                        krbLastPwdChange: {lpc}
                        """).format(dn=user_dn,
                                    lpc=old_lastchange.strftime(
                                        '%Y%m%d%H%M%SZ'))
                    tasks.ldapmodify_dm(master, ldif)

                    requested = (datetime.utcnow()
                                 + timedelta(days=3650)).replace(
                                     microsecond=0)
                    cmd = master.run_command(
                        ['ipa', 'user-mod', aged_user,
                         '--password-expiration',
                         requested.strftime('%Y%m%d%H%M%SZ')],
                        raiseonerr=False)
                    assert cmd.returncode != 0, (
                        'beyond-policy request for an aged password was '
                        'accepted, exit code 0')
                    assert 'Constraint violation' in cmd.stderr_text, (
                        'beyond-policy request for an aged password did not '
                        'fail with a constraint violation: %s'
                        % cmd.stderr_text)
                    # the request was lastchange-anchored: an expiration
                    # within lastchange + max_pwd_life would still be
                    # accepted even though it is beyond timeNow-based cap
                    within = old_lastchange + timedelta(
                        seconds=max_life_secs) - timedelta(days=1)
                    master.run_command(
                        ['ipa', 'user-mod', aged_user,
                         '--password-expiration',
                         within.strftime('%Y%m%d%H%M%SZ')])
                    stored = stored_expirations(aged_user)
                    assert len(stored) == 1, (
                        'krbPasswordExpiration must be single-valued, '
                        'got %r' % stored)
                    assert abs((stored[0] - within).total_seconds()) < 120, (
                        'lastchange-anchored within-policy request %s not '
                        'honored, stored %s' % (within, stored[0]))
                finally:
                    master.run_command(['ipa', 'user-del', aged_user],
                                       raiseonerr=False)

            # A schema-valid GeneralizedTime with a timezone offset must
            # be compared as the correct UTC instant, not bypass the limit.
            if max_life_secs:
                offset_user = 'pwdexpoffset'
                master.run_command(['ipa', 'user-add', offset_user,
                                    '--first', offset_user, '--last',
                                    offset_user])
                try:
                    user_dn = ('uid={user},cn=users,cn=accounts,{base_dn}'
                               .format(user=offset_user, base_dn=base_dn))
                    # 3650 days ahead, expressed with a +0100 offset
                    requested = (datetime.utcnow()
                                 + timedelta(days=3650)).replace(
                                     microsecond=0)
                    offset_time = (requested
                                   + timedelta(hours=1)).strftime(
                                       '%Y%m%d%H%M%S+0100')
                    ldif = textwrap.dedent("""
                        dn: {dn}
                        changetype: modify
                        replace: krbPasswordExpiration
                        krbPasswordExpiration: {exp}
                        """).format(dn=user_dn, exp=offset_time)
                    raw = tasks.ldapmodify_dm(master, ldif,
                                              raiseonerr=False)
                    assert raw.returncode != 0, (
                        'offset-form expiration %s bypassed the policy '
                        'limit via raw LDAP modify' % offset_time)
                    assert 'Constraint violation' in raw.stderr_text, (
                        'offset-form raw LDAP modify did not fail with a '
                        'constraint violation: %s' % raw.stderr_text)
                    cmd = master.run_command(
                        ['ipa', 'user-mod', offset_user,
                         '--password-expiration', offset_time],
                        raiseonerr=False)
                    assert cmd.returncode != 0, (
                        'offset-form expiration %s bypassed the policy '
                        'limit' % offset_time)
                finally:
                    master.run_command(['ipa', 'user-del', offset_user],
                                       raiseonerr=False)

            # A value-less MOD_REPLACE deletes the attribute (this is how
            # ldap2.remove_principal_key() clears krbLastPwdChange on
            # host unenroll). The pre-op must not treat it as an error and
            # must not anchor the expiration cap at a captured value.
            del_user = 'pwdexpdellastchange'
            master.run_command(['ipa', 'user-add', del_user,
                                '--first', del_user, '--last', del_user])
            try:
                user_dn = ('uid={user},cn=users,cn=accounts,{base_dn}'
                           .format(user=del_user, base_dn=base_dn))
                ldif = textwrap.dedent("""
                    dn: {dn}
                    changetype: modify
                    replace: krbLastPwdChange
                    """).format(dn=user_dn)
                result = tasks.ldapmodify_dm(master, ldif,
                                             raiseonerr=False)
                assert result.returncode == 0, (
                    'value-less krbLastPwdChange replace was rejected: %s'
                    % result.stderr_text)
            finally:
                master.run_command(['ipa', 'user-del', del_user],
                                   raiseonerr=False)
        finally:
            master.run_command(['ipa', 'user-del', user], raiseonerr=False)

    def get_krbinfo(self, user):
        base_dn = str(self.master.domain.basedn)
        result = tasks.ldapsearch_dm(
            self.master,
            'uid={user},cn=users,cn=accounts,{base_dn}'.format(
                user=user, base_dn=base_dn),
            ['krblastpwdchange', 'krbpasswordexpiration'],
            scope='base'
        )
        output = result.stdout_text.lower()

        # extract krblastpwdchange and krbpasswordexpiration
        krbchg_pattern = 'krblastpwdchange: (.+)\n'
        krbexp_pattern = 'krbpasswordexpiration: (.+)\n'
        krblastpwdchange = re.findall(krbchg_pattern, output)[0]
        krbexp = re.findall(krbexp_pattern, output)[0]
        return krblastpwdchange, krbexp

    def test_ldapmodify_password_issue7601(self):
        user = 'ipauser'
        original_passwd = 'Secret123'
        new_passwd = 'userPasswd123'
        new_passwd2 = 'mynewPwd123'
        master = self.master
        base_dn = str(master.domain.basedn)

        # Create a user with a password
        tasks.kinit_admin(master)
        add_password_stdin_text = "{pwd}\n{pwd}".format(pwd=original_passwd)
        master.run_command(['ipa', 'user-add', user,
                            '--first', user,
                            '--last', user,
                            '--password'],
                           stdin_text=add_password_stdin_text)
        # kinit as that user in order to modify the pwd
        user_kinit_stdin_text = "{old}\n%{new}\n%{new}\n".format(
            old=original_passwd,
            new=original_passwd)
        master.run_command(['kinit', user], stdin_text=user_kinit_stdin_text)
        # Retrieve krblastpwdchange and krbpasswordexpiration
        krblastpwdchange, krbexp = self.get_krbinfo(user)

        # sleep 1 sec (krblastpwdchange and krbpasswordexpiration have at most
        # a 1s precision)
        time.sleep(1)
        # perform ldapmodify on userpassword as dir mgr
        entry_ldif = textwrap.dedent("""
            dn: uid={user},cn=users,cn=accounts,{base_dn}
            changetype: modify
            replace: userpassword
            userpassword: {new_passwd}
        """).format(
            user=user,
            base_dn=base_dn,
            new_passwd=new_passwd)
        tasks.ldapmodify_dm(master, entry_ldif)

        # Test new password with kinit
        master.run_command(['kinit', user], stdin_text=new_passwd)

        # both should have changed
        newkrblastpwdchange, newkrbexp = self.get_krbinfo(user)
        assert newkrblastpwdchange != krblastpwdchange
        assert newkrbexp != krbexp

        # Now test passwd modif with ldappasswd
        time.sleep(1)
        master.run_command([
            paths.LDAPPASSWD,
            '-D', str(master.config.dirman_dn),
            '-w', master.config.dirman_password,
            '-a', new_passwd,
            '-s', new_passwd2,
            '-x', '-ZZ',
            '-H', 'ldap://{hostname}'.format(hostname=master.hostname),
            'uid={user},cn=users,cn=accounts,{base_dn}'.format(
                user=user, base_dn=base_dn)]
        )
        # Test new password with kinit
        master.run_command(['kinit', user], stdin_text=new_passwd2)

        # both should have changed
        newkrblastpwdchange2, newkrbexp2 = self.get_krbinfo(user)
        assert newkrblastpwdchange != newkrblastpwdchange2
        assert newkrbexp != newkrbexp2

    def test_change_sysaccount_pwd_history_issue7181(self, pwpolicy_global):
        """
        Test that a sysacount user maintains no password history
        because they do not have a Kerberos identity.
        """
        sysuser = 'sysuser'
        original_passwd = 'Secret123'
        new_passwd = 'userPasswd123'

        master = self.master

        # Add a system account and add it to a group managed by the policy
        base_dn = str(master.domain.basedn)
        entry_ldif = textwrap.dedent("""
            dn: uid={account_name},cn=sysaccounts,cn=etc,{base_dn}
            changetype: add
            objectclass: account
            objectclass: simplesecurityobject
            uid: {account_name}
            userPassword: {original_passwd}
            passwordExpirationTime: 20380119031407Z
            nsIdleTimeout: 0
        """).format(
            account_name=sysuser,
            base_dn=base_dn,
            original_passwd=original_passwd)

        tasks.ldapmodify_dm(master, entry_ldif)

        # Now change the password. It should succeed since password
        # policy doesn't apply to non-Kerberos users.
        tasks.ldappasswd_sysaccount_change(sysuser, original_passwd,
                                           new_passwd, master)
        tasks.ldappasswd_sysaccount_change(sysuser, new_passwd,
                                           original_passwd, master)
        tasks.ldappasswd_sysaccount_change(sysuser, original_passwd,
                                           new_passwd, master)

    def test_change_user_pwd_history_issue7181(self, pwpolicy_global):
        """
        Test that password history for a normal IPA user is honored.
        """
        user = 'user1'
        original_passwd = 'Secret123'
        new_passwd = 'userPasswd123'

        master = self.master

        tasks.user_add(master, user, password=original_passwd)

        tasks.ldappasswd_user_change(user, original_passwd,
                                     new_passwd, master)
        tasks.ldappasswd_user_change(user, new_passwd,
                                     original_passwd, master)
        try:
            tasks.ldappasswd_user_change(user, original_passwd,
                                         new_passwd, master)
        except CalledProcessError as e:
            if e.returncode != 1:
                raise
        else:
            pytest.fail("Password change violating policy did not fail")

    def test_dm_change_user_pwd_history_issue7181(self, pwpolicy_global):
        """
        Test that password policy is not applied with Directory Manager.

        The minimum lifetime of the password is set to 1 hour. Confirm
        that the user cannot re-change their password immediately but
        the DM can.
        """
        user = 'user1'
        original_passwd = 'Secret123'
        new_passwd = 'newPasswd123'

        master = self.master

        # reset minimum life to 1 hour.
        self.master.run_command(
            ["ipa", "pwpolicy-mod", "--minlife=1"],
        )

        try:
            tasks.ldappasswd_user_change(user, original_passwd,
                                         new_passwd, master)
        except CalledProcessError as e:
            if e.returncode != 1:
                raise
        else:
            pytest.fail("Password change violating policy did not fail")

        # DM should be able to change any password regardless of policy
        try:
            tasks.ldappasswd_user_change(user, new_passwd,
                                         original_passwd, master,
                                         use_dirman=True)
        except CalledProcessError:
            pytest.fail("Password change failed when it should not")

    def test_huge_password(self):
        user = 'toolonguser'
        hostname = 'toolong.{}'.format(self.master.domain.name)
        huge_password = ipa_generate_password(min_len=1536)
        original_passwd = 'Secret123'
        master = self.master
        base_dn = str(master.domain.basedn)

        # Create a user with a password that is too long
        tasks.kinit_admin(master)
        add_password_stdin_text = "{pwd}\n{pwd}".format(pwd=huge_password)
        result = master.run_command(['ipa', 'user-add', user,
                                     '--first', user,
                                     '--last', user,
                                     '--password'],
                                    stdin_text=add_password_stdin_text,
                                    raiseonerr=False)
        assert result.returncode != 0

        # Try again with a normal password
        add_password_stdin_text = "{pwd}\n{pwd}".format(pwd=original_passwd)
        master.run_command(['ipa', 'user-add', user,
                            '--first', user,
                            '--last', user,
                            '--password'],
                           stdin_text=add_password_stdin_text)

        # kinit as that user in order to modify the pwd
        user_kinit_stdin_text = "{old}\n%{new}\n%{new}\n".format(
            old=original_passwd,
            new=original_passwd)
        master.run_command(['kinit', user], stdin_text=user_kinit_stdin_text)
        # sleep 1 sec (krblastpwdchange and krbpasswordexpiration have at most
        # a 1s precision)
        time.sleep(1)
        # perform ldapmodify on userpassword as dir mgr
        entry_ldif = textwrap.dedent("""
            dn: uid={user},cn=users,cn=accounts,{base_dn}
            changetype: modify
            replace: userpassword
            userpassword: {new_passwd}
        """).format(
            user=user,
            base_dn=base_dn,
            new_passwd=huge_password)

        result = tasks.ldapmodify_dm(master, entry_ldif, raiseonerr=False)
        assert result.returncode != 0

        # ask_password in ipa-getkeytab will complain about too long password
        keytab_file = os.path.join(self.master.config.test_dir,
                                   'user.keytab')
        password_stdin_text = "{pwd}\n{pwd}".format(pwd=huge_password)
        result = self.master.run_command(['ipa-getkeytab',
                                          '-p', user,
                                          '-P',
                                          '-k', keytab_file,
                                          '-s', self.master.hostname],
                                         stdin_text=password_stdin_text,
                                         raiseonerr=False)
        assert result.returncode != 0
        assert "clear-text password is too long" in result.stderr_text

        # Create a host with a user-set OTP that is too long
        tasks.kinit_admin(master)
        result = master.run_command(['ipa', 'host-add', '--force',
                                     hostname,
                                     '--password', huge_password],
                                    raiseonerr=False)
        assert result.returncode != 0

        # Try again with a valid password
        result = master.run_command(['ipa', 'host-add', '--force',
                                     hostname,
                                     '--password', original_passwd],
                                    raiseonerr=False)
        assert result.returncode == 0

    def test_cleartext_password_httpd_log(self):
        """Test to check password leak in apache error log

        Host enrollment with OTP used to log the password in cleartext
        to apache error log. This test ensures that the password should
        not be log in cleartext.

        related: https://codeberg.org/freeipa/freeipa/issues/8017
        """
        hostname = 'test.{}'.format(self.master.domain.name)
        passwd = 'Secret123'

        self.master.run_command(['ipa', 'host-add', '--force',
                                 hostname, '--password', passwd])

        # remove added host i.e cleanup
        self.master.run_command(['ipa', 'host-del', hostname])

        result = self.master.run_command(['grep', hostname,
                                          paths.VAR_LOG_HTTPD_ERROR])
        assert passwd not in result.stdout_text

    def test_change_selinuxusermaporder(self):
        """
        An update file meant to ensure a more sane default was
        overriding any customization done to the order.
        """
        maporder = "unconfined_u:s0-s0:c0.c1023"

        # set a new default
        tasks.kinit_admin(self.master)
        result = self.master.run_command(
            ["ipa", "config-mod",
             "--ipaselinuxusermaporder={}".format(maporder)],
            raiseonerr=False
        )
        assert result.returncode == 0

        # apply the update
        result = self.master.run_command(
            ["ipa-server-upgrade"],
            raiseonerr=False
        )
        assert result.returncode == 0

        # ensure result is the same
        result = self.master.run_command(
            ["ipa", "config-show"],
            raiseonerr=False
        )
        assert result.returncode == 0
        assert "SELinux user map order: {}".format(
            maporder) in result.stdout_text

    def test_ipa_console(self):
        tasks.kinit_admin(self.master)
        result = self.master.run_command(
            ["ipa", "console"],
            stdin_text="api.env"
        )
        assert "ipalib.config.Env" in result.stdout_text

        filename = tasks.upload_temp_contents(
            self.master,
            "print(api.env)\n"
        )
        result = self.master.run_command(
            ["ipa", "console", filename],
        )
        assert "ipalib.config.Env" in result.stdout_text

    def test_list_help_topics(self):
        tasks.kinit_admin(self.master)
        result = self.master.run_command(
            ["ipa", "help", "topics"],
            raiseonerr=False
        )
        assert result.returncode == 0

    def test_ssh_key_connection(self, tmpdir):
        """
        Integration test for https://pagure.io/SSSD/sssd/issue/3747
        """

        test_user = 'test-ssh'

        pub_keys = []

        for i in range(40):
            ssh_key_pair = tasks.generate_ssh_keypair()
            pub_keys.append(ssh_key_pair[1])
            with open(os.path.join(
                    tmpdir, 'ssh_priv_{}'.format(i)), 'w') as fp:
                fp.write(ssh_key_pair[0])
                fp.write(os.linesep)

        tasks.kinit_admin(self.master)
        self.master.run_command(['ipa', 'user-add', test_user,
                                 '--first=tester', '--last=tester'])

        keys_opts = ' '.join(['--ssh "{}"'.format(k) for k in pub_keys])
        self.master.run_command(
            shlex.split('ipa user-mod {} {}'.format(test_user, keys_opts))
        )

        # connect with first SSH key
        first_priv_key_path = os.path.join(tmpdir, 'ssh_priv_1')
        # change private key permission to comply with SS rules
        os.chmod(first_priv_key_path, 0o600)

        # Make sure that / has rwxr-xr-x permissions on the master
        # otherwise sshd will deny login using private key
        # https://access.redhat.com/solutions/6798261
        self.master.run_command(['chmod', '755', '/'])

        # start to look at logs a bit before "now"
        # https://codeberg.org/freeipa/freeipa/issues/8432
        since = time.strftime(
            '%Y-%m-%d %H:%M:%S',
            (datetime.now() - timedelta(seconds=10)).timetuple()
        )

        # Wait for sssd to be back online, hence test-user to become available
        tasks.wait_for_sssd_domain_status_online(self.master)

        tasks.run_ssh_cmd(
            to_host=self.master.external_hostname, username=test_user,
            auth_method="key", private_key_path=first_priv_key_path
        )

        expected_missing_msg = "exited on signal 13"
        # closing session marker(depends on PAM stack of sshd)
        expected_msgs = [
            f"session closed for user {test_user}",
            f"Disconnected from user {test_user}",
        ]

        def test_cb(stdout):
            # check if expected message logged and expected missing one not
            return (
                any(m in stdout for m in expected_msgs)
                and expected_missing_msg not in stdout
            )

        # sshd don't flush its logs to syslog immediately
        cmd = ["journalctl", "-u", "sshd", f"--since={since}"]
        tasks.run_repeatedly(self.master, command=cmd, test=test_cb)

        # cleanup
        self.master.run_command(['ipa', 'user-del', test_user])

    def test_ssh_leak(self):
        """
        Integration test for https://pagure.io/SSSD/sssd/issue/3794
        """

        def count_pipes():

            res = self.master.run_command(['pidof', 'sssd_ssh'])
            pid = res.stdout_text.strip()
            proc_path = '/proc/{}/fd'.format(pid)
            res = self.master.run_command(['ls', '-la', proc_path])
            fds_text = res.stdout_text.strip()
            return sum((1 for _ in re.finditer(r'pipe', fds_text)))

        test_user = 'test-ssh'

        tasks.kinit_admin(self.master)
        self.master.run_command(['ipa', 'user-add', test_user,
                                 '--first=tester', '--last=tester'])

        certs = []

        # we are ok with whatever certificate for this test
        external_ca = ExternalCA()
        for _dummy in range(3):
            cert = external_ca.create_ca()
            cert = tasks.strip_cert_header(cert.decode('utf-8'))
            certs.append('"{}"'.format(cert))

        cert_args = list(
            chain.from_iterable(list(zip(repeat('--certificate'), certs))))
        cmd = 'ipa user-add-cert {} {}'.format(test_user, ' '.join(cert_args))
        self.master.run_command(cmd)

        tasks.clear_sssd_cache(self.master)

        num_of_pipes = count_pipes()

        for _dummy in range(3):
            self.master.run_command([paths.SSS_SSH_AUTHORIZEDKEYS, test_user])
            current_num_of_pipes = count_pipes()
            assert current_num_of_pipes == num_of_pipes

        # cleanup
        self.master.run_command(['ipa', 'user-del', test_user])

    def test_certificate_out_write_to_file(self):
        # commands to test; name of temporary file will be appended
        result = self.master.run_command([
            'openssl', 'x509', '-serial', '-noout', '-in', paths.IPA_CA_CRT
        ])
        serial = result.stdout_text.strip().split('=', maxsplit=1)[1]
        commands = [
            ['ipa', 'cert-show', serial, '--certificate-out'],
            ['ipa', 'cert-show', serial, '--chain', '--certificate-out'],
            ['ipa', 'ca-show', 'ipa', '--certificate-out'],
            ['ipa', 'ca-show', 'ipa', '--chain', '--certificate-out'],
        ]

        for command in commands:
            cmd = self.master.run_command(['mktemp'])
            filename = cmd.stdout_text.strip()

            self.master.run_command(command + [filename])

            # Check that a PEM file was written.  If --chain was
            # used, load_pem_x509_certificate will return the
            # first certificate, which is fine for this test.
            data = self.master.get_file_contents(filename)
            x509.load_pem_x509_certificate(data, backend=default_backend())

            self.master.run_command(['rm', '-f', filename])

        # Ensure that ca/cert-show doesn't leave an empty file when
        # the requested ca/cert does not exist.
        commands = [
            ['ipa', 'cert-show', '0xdeadbeef', '--certificate-out'],
            ['ipa', 'ca-show', 'notfound', '--certificate-out'],
        ]

        for command in commands:
            cmd = self.master.run_command(['mktemp', '--dry-run'])
            filename = cmd.stdout_text.strip()

            result = self.master.run_command(command + [filename],
                                             raiseonerr=False)
            assert result.returncode == 2

            result = self.master.run_command(
                ['stat', filename],
                raiseonerr=False
            )
            assert result.returncode == 1

    def test_sssd_ifp_access_ipaapi(self):
        # check that ipaapi is allowed to access sssd-ifp for smartcard auth
        # https://codeberg.org/freeipa/freeipa/issues/7751
        username = 'admin'
        # get UID for user
        result = self.master.run_command(['ipa', 'user-show', username])
        mo = re.search(r'UID: (\d+)', result.stdout_text)
        assert mo is not None, result.stdout_text
        uid = mo.group(1)

        cmd = [
            'dbus-send',
            '--print-reply', '--system',
            '--dest=org.freedesktop.sssd.infopipe',
            '/org/freedesktop/sssd/infopipe/Users',
            'org.freedesktop.sssd.infopipe.Users.FindByName',
            'string:{}'.format(username)
        ]
        # test IFP as root
        result = self.master.run_command(cmd)
        assert uid in result.stdout_text

        # test IFP as ipaapi
        result = self.master.run_command(
            ['runuser', '-u', IPAAPI_USER, '--'] + cmd
        )
        assert uid in result.stdout_text

    def test_ipa_cacert_manage_install(self):
        # Re-install the IPA CA
        self.master.run_command([
            paths.IPA_CACERT_MANAGE,
            'install',
            paths.IPA_CA_CRT])

        # Test a non-existent file
        result = self.master.run_command([
            paths.IPA_CACERT_MANAGE,
            'install',
            '/run/cert_not_found'], raiseonerr=False)
        assert result.returncode == 1

        cmd = self.master.run_command(['mktemp'])
        filename = cmd.stdout_text.strip()

        for contents in (good_pkcs7,):
            self.master.put_file_contents(filename, contents)
            result = self.master.run_command([
                paths.IPA_CACERT_MANAGE,
                'install',
                filename])
        # remove the subject of good_pkcs7 we just added to avoid
        # future failures.
        self.master.run_command([
            paths.IPA_CACERT_MANAGE,
            'delete',
            'CN=Certificate Authority,O=EXAMPLE.COM'])

        for contents in (badcert,):
            self.master.put_file_contents(filename, contents)
            result = self.master.run_command([
                paths.IPA_CACERT_MANAGE,
                'install',
                filename], raiseonerr=False)
            assert result.returncode == 1

        self.master.run_command(['rm', '-f', filename])

    def test_hbac_systemd_user(self):
        # https://codeberg.org/freeipa/freeipa/issues/7831
        tasks.kinit_admin(self.master)
        # check for presence
        self.master.run_command(
            ['ipa', 'hbacsvc-show', 'systemd-user']
        )
        result = self.master.run_command(
            ['ipa', 'hbacrule-show', 'allow_systemd-user', '--all']
        )
        lines = set(l.strip() for l in result.stdout_text.split('\n'))
        assert 'User category: all' in lines
        assert 'Host category: all' in lines
        assert 'Enabled: True' in lines
        assert 'HBAC Services: systemd-user' in lines
        assert 'accessruletype: allow' in lines

        # delete both
        self.master.run_command(
            ['ipa', 'hbacrule-del', 'allow_systemd-user']
        )
        self.master.run_command(
            ['ipa', 'hbacsvc-del', 'systemd-user']
        )

        # run upgrade
        result = self.master.run_command(['ipa-server-upgrade'])
        assert 'Created hbacsvc systemd-user' in result.stderr_text
        assert 'Created hbac rule allow_systemd-user' in result.stderr_text

        # check for presence
        result = self.master.run_command(
            ['ipa', 'hbacrule-show', 'allow_systemd-user', '--all']
        )
        lines = set(l.strip() for l in result.stdout_text.split('\n'))
        assert 'User category: all' in lines
        assert 'Host category: all' in lines
        assert 'Enabled: True' in lines
        assert 'HBAC Services: systemd-user' in lines
        assert 'accessruletype: allow' in lines

        self.master.run_command(
            ['ipa', 'hbacsvc-show', 'systemd-user']
        )

        # only delete rule
        self.master.run_command(
            ['ipa', 'hbacrule-del', 'allow_systemd-user']
        )

        # run upgrade
        result = self.master.run_command(['ipa-server-upgrade'])
        assert (
            'hbac service systemd-user already exists' in result.stderr_text
        )
        assert (
            'Created hbac rule allow_systemd-user' not in result.stderr_text
        )
        result = self.master.run_command(
            ['ipa', 'hbacrule-show', 'allow_systemd-user'],
            raiseonerr=False
        )
        assert result.returncode != 0
        assert 'HBAC rule not found' in result.stderr_text

    def test_config_show_configured_services(self):
        # https://codeberg.org/freeipa/freeipa/issues/7929
        states = {CONFIGURED_SERVICE, ENABLED_SERVICE, HIDDEN_SERVICE}
        dn = DN(
            ('cn', 'HTTP'), ('cn', self.master.hostname), ('cn', 'masters'),
            ('cn', 'ipa'), ('cn', 'etc'),
            self.master.domain.basedn
        )

        conn = self.master.ldap_connect()
        entry = conn.get_entry(dn)

        # original setting and all settings without state
        orig_cfg = list(entry['ipaConfigString'])
        other_cfg = [item for item in orig_cfg if item not in states]

        try:
            # test with hidden
            cfg = [HIDDEN_SERVICE]
            cfg.extend(other_cfg)
            entry['ipaConfigString'] = cfg
            conn.update_entry(entry)
            self.master.run_command(['ipa', 'config-show'])

            # test with configured
            cfg = [CONFIGURED_SERVICE]
            cfg.extend(other_cfg)
            entry['ipaConfigString'] = cfg
            conn.update_entry(entry)
            self.master.run_command(['ipa', 'config-show'])
        finally:
            # reset
            entry['ipaConfigString'] = orig_cfg
            conn.update_entry(entry)

    def test_ssh_from_controller(self):
        """https://pagure.io/SSSD/sssd/issue/3979
        Test ssh from test controller after adding
        ldap_deref_threshold=0 to sssd.conf on master

        Steps:
        1. setup a master
        2. add ldap_deref_threshold=0 to sssd.conf on master
        3. add an ipa user
        4. ssh from controller to master using the user created in step 3
        """

        cmd = self.master.run_command(['sssd', '--version'])
        sssd_version = platform_tasks.parse_ipa_version(
            cmd.stdout_text.strip())
        if sssd_version < platform_tasks.parse_ipa_version('2.2.0'):
            pytest.xfail(reason="sssd 2.2.0 unavailable in F29 nightly")

        # add ldap_deref_threshold=0 to /etc/sssd/sssd.conf
        sssd_conf_backup = tasks.FileBackup(self.master, paths.SSSD_CONF)
        with tasks.remote_sssd_config(self.master) as sssd_config:
            sssd_config.edit_domain(
                self.master.domain, 'ldap_deref_threshold', 0)

        test_user = "testuser" + str(random.randint(200000, 9999999))
        password = "Secret123"
        try:
            self.master.run_command(['systemctl', 'restart', 'sssd.service'])

            # kinit admin
            tasks.kinit_admin(self.master)

            # add ipa user
            tasks.create_active_user(
                self.master, test_user, password=password
            )
            tasks.kdestroy_all(self.master)
            tasks.kinit_as_user(
                self.master, test_user, password
            )
            tasks.kdestroy_all(self.master)

            tasks.run_ssh_cmd(
                to_host=self.master.external_hostname, username=test_user,
                auth_method="password", password=password
            )

        finally:
            sssd_conf_backup.restore()
            self.master.run_command(['systemctl', 'restart', 'sssd.service'])

    def test_user_mod_change_capitalization_issue5879(self):
        """
        Test that an existing user which has been modified using ipa user-mod
        and has the first and last name beginning with caps does not
        throw the error 'ipa: ERROR: Type or value exists:' and
        instead gets modified

        This is a test case for Codeberg issue
        https://codeberg.org/freeipa/freeipa/issues/5879

        Steps:
        1. setup a master
        2. add ipa user on master
        3. now run ipa user-mod and specifying capital letters in names
        4. user details should be modified
        5. ipa: ERROR: Type or value exists is not displayed on console.
        """
        # Create an ipa-user
        tasks.kinit_admin(self.master)
        ipauser = 'ipauser1'
        first = 'ipauser'
        modfirst = 'IpaUser'
        last = 'test'
        modlast = 'Test'
        password = 'Secret123'
        self.master.run_command(
            ['ipa', 'user-add', ipauser, '--first', first, '--last', last,
             '--password'],
            stdin_text="%s\n%s\n" % (password, password))
        cmd = self.master.run_command(
            ['ipa', 'user-mod', ipauser, '--first', modfirst,
             '--last', modlast])
        assert 'Modified user "%s"' % (ipauser) in cmd.stdout_text
        assert 'First name: %s' % (modfirst) in cmd.stdout_text
        assert 'Last name: %s' % (modlast) in cmd.stdout_text

    @pytest.mark.skip_if_platform(
        "debian", reason="Crypto policy is not supported on Debian"
    )
    def test_enabled_tls_protocols(self):
        """Check Apache has same TLS versions enabled as crypto policy

        This is the regression test for issue
        https://codeberg.org/freeipa/freeipa/issues/7995.
        """
        def is_tls_version_enabled(tls_version):
            res = self.master.run_command(
                ['openssl', 's_client',
                 '-connect', '{}:443'.format(self.master.hostname),
                 '-{}'.format(tls_version)],
                stdin_text='\n',
                ok_returncode=[0, 1]
            )
            return res.returncode == 0

        # get minimum version from current crypto-policy
        openssl_cnf = self.master.get_file_contents(
            paths.CRYPTO_POLICY_OPENSSLCNF_FILE,
            encoding="utf-8"
        )
        mo = re.search(r"MinProtocol\s*=\s*(TLSv[0-9.]+)", openssl_cnf)
        assert mo
        min_tls = mo.group(1)
        # Fedora DEFAULT has TLS 1.0 enabled, NEXT has TLS 1.2
        # even FUTURE crypto policy has TLS 1.2 as minimum version
        assert min_tls in {"TLSv1", "TLSv1.2"}

        # On Fedora FreeIPA still disables TLS 1.0 and 1.1 in ssl.conf.

        assert not is_tls_version_enabled('tls1')
        assert not is_tls_version_enabled('tls1_1')
        assert is_tls_version_enabled('tls1_2')
        assert is_tls_version_enabled('tls1_3')

    def test_sss_ssh_authorizedkeys(self):
        """Login via Ssh using private-key for ipa-user should work.

        Test for : https://pagure.io/SSSD/sssd/issue/3937
        Steps:
        1) setup user with ssh-key and certificate stored in ipaserver
        2) simulate p11_child timeout
        3) try to login via ssh using private key.
        """
        user = 'testsshuser'
        passwd = 'Secret123'
        user_key = tasks.create_temp_file(self.master, create_file=False)
        pem_file = tasks.create_temp_file(self.master)
        # Create a user with a password
        tasks.create_active_user(self.master, user, passwd, extra_args=[
            '--homedir', '/home/{}'.format(user)])
        tasks.kinit_admin(self.master)
        # STIG crypto policy omits ssh-ed25519 from PubkeyAcceptedAlgorithms.
        tasks.run_command_as_user(
            self.master, user, ['ssh-keygen', '-t', 'rsa', '-b', '2048',
                                '-N', '', '-f', user_key])
        ssh_pub_key = self.master.get_file_contents('{}.pub'.format(
            user_key), encoding='utf-8')
        openssl_cmd = [
            'openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-days', '365',
            '-nodes', '-out', pem_file, '-subj', '/CN=' + user]
        self.master.run_command(openssl_cmd)
        cert_b64 = self.get_cert_base64(self.master, pem_file)
        sssd_p11_child = '/usr/libexec/sssd/p11_child'
        backup = tasks.FileBackup(self.master, sssd_p11_child)
        try:
            content = '#!/bin/bash\nsleep 999999'
            # added sleep to simulate the timeout for p11_child
            self.master.put_file_contents(sssd_p11_child, content)
            self.master.run_command(
                ['ipa', 'user-mod', user, '--ssh', ssh_pub_key])
            self.master.run_command([
                'ipa', 'user-add-cert', user, '--certificate', cert_b64])
            # clear cache to avoid SSSD to check the user in old lookup
            tasks.clear_sssd_cache(self.master)
            result = self.master.run_command(
                [paths.SSS_SSH_AUTHORIZEDKEYS, user])
            assert ssh_pub_key in result.stdout_text
            # login to the system
            self.master.run_command(
                ['ssh', '-v', '-o', 'PasswordAuthentication=no',
                 '-o', 'GSSAPIAuthentication=no',
                 '-o', 'IdentitiesOnly=yes', '-o', 'StrictHostKeyChecking=no',
                 '-o', 'ConnectTimeout=10', '-l', user, '-i', user_key,
                 self.master.hostname, 'true'])
        finally:
            # cleanup
            self.master.run_command(['ipa', 'user-del', user])
            backup.restore()
            self.master.run_command(['rm', '-f', pem_file, user_key,
                                     '{}.pub'.format(user_key)])

    def test_cacert_manage(self):
        """Exercise ipa-cacert-manage delete"""

        # deletion without nickname
        result = self.master.run_command(
            ['ipa-cacert-manage', 'delete'],
            raiseonerr=False
        )
        assert result.returncode != 0

        # deletion with an unknown nickname
        result = self.master.run_command(
            ['ipa-cacert-manage', 'delete', 'unknown'],
            raiseonerr=False
        )
        assert result.returncode != 0
        assert "Unknown CA 'unknown'" in result.stderr_text

        # deletion of IPA CA
        ipa_ca_nickname = get_ca_nickname(self.master.domain.realm)
        result = self.master.run_command(
            ['ipa-cacert-manage', 'delete', ipa_ca_nickname],
            raiseonerr=False
        )
        assert result.returncode != 0
        assert 'The IPA CA cannot be removed with this tool' in \
               result.stderr_text

        # Install 3rd party CA's, Let's Encrypt in this case
        for cert in (isrgrootx1, letsencryptauthorityr12):
            certfile = os.path.join(self.master.config.test_dir, 'cert.pem')
            self.master.put_file_contents(certfile, cert)
            result = self.master.run_command(
                ['ipa-cacert-manage', 'install', certfile],
            )

        # deletion of a root CA needed by a subCA, without -f option
        result = self.master.run_command(
            ['ipa-cacert-manage', 'delete', isrgrootx1_nick],
            raiseonerr=False
        )
        assert result.returncode != 0
        assert "Verifying removal of \'%s\' failed. Removing part of the " \
               "chain? certutil: certificate is invalid: Peer's " \
               "Certificate issuer is not recognized." \
               % isrgrootx1_nick in result.stderr_text

        # deletion of a root CA needed by a subCA, with -f option
        result = self.master.run_command(
            ['ipa-cacert-manage', 'delete', isrgrootx1_nick, '-f'],
            raiseonerr=False
        )
        assert result.returncode == 0

        # deletion of a subca
        result = self.master.run_command(
            ['ipa-cacert-manage', 'delete', le_r12_nick],
            raiseonerr=False
        )
        assert result.returncode == 0

    def test_ipa_adtrust_install_with_locale_issue8066(self):
        """
        This test checks that ipa-adtrust-install command runs successfully
        on a system with locale en_IN.UTF-8 without displaying error below
        'IndexError: list index out of range'
        This is a testcase for Codeberg issue
        https://codeberg.org/freeipa/freeipa/issues/8066
        """
        # Set locale to en_IN.UTF-8 in .bashrc file to avoid reboot
        tasks.kinit_admin(self.master)
        BASHRC_CFG = "/root/.bashrc"
        bashrc_backup = tasks.FileBackup(self.master, BASHRC_CFG)
        exp_msg = "en_IN.UTF-8"
        try:
            self.master.run_command(
                'echo "export LC_TIME=en_IN.UTF-8" >> ' + BASHRC_CFG
            )
            result = self.master.run_command('echo "$LC_TIME"')
            assert result.stdout_text.rstrip() == exp_msg
            # Install ipa-server-adtrust and check status
            msg1 = (
                "Unexpected error - see /var/log/ipaserver-install.log"
                "for details"
            )
            msg2 = "IndexError: list index out of range"
            tasks.install_packages(self.master, ["*ipa-server-trust-ad"])
            result = self.master.run_command(
                ["ipa-adtrust-install", "-U"], raiseonerr=False
            )
            assert msg1 not in result.stderr_text
            assert msg2 not in result.stderr_text
        finally:
            bashrc_backup.restore()

    @pytest.fixture
    def user_creation_deletion(self):
        # create user
        self.testuser = 'testuser'
        tasks.create_active_user(self.master, self.testuser, 'Secret123')

        yield

        # cleanup
        tasks.kinit_admin(self.master)
        self.master.run_command(['ipa', 'user-del', self.testuser])

    def test_login_wrong_password(self, user_creation_deletion):
        """Test ipa user login with wrong password

        When ipa user login to machine using wrong password, it
        should log proper message

        related: https://github.com/SSSD/sssd/issues/5139
        """
        # try to login with wrong password
        sssd_version = tasks.get_sssd_version(self.master)
        if (sssd_version < tasks.parse_version('2.3.0')):
            pytest.xfail('Fix is part of sssd 2.3.0 and is'
                         ' available from fedora32 onwards')

        password = 'WrongPassword'

        # SSSD may be offline after dirsrv restarts (e.g. ipa-adtrust-install
        # in FIPS). Without a resolvable user, sshd treats the account as
        # invalid and auth never reaches pam_sss.
        tasks.wait_for_sssd_domain_status_online(self.master)
        tasks.run_repeatedly(
            self.master,
            command=['getent', 'passwd', self.testuser],
            test=lambda stdout: self.testuser in stdout,
            timeout=120,
        )

        # Use master clock: controller time can be ahead of the host and
        # make journalctl --since miss sshd logs (codeberg #8432).
        since = self.master.run_command(
            ['date', '-d', '10 seconds ago', '+%Y-%m-%d %H:%M:%S']
        ).stdout_text.strip()

        tasks.run_ssh_cmd(
            to_host=self.master.external_hostname, username=self.testuser,
            auth_method="password", password=password,
            expect_auth_failure=True
        )

        expected_msg = (
            f"pam_sss(sshd:auth): received for user {self.testuser}: 7"
            " (Authentication failure)"
        )

        def test_cb(stdout):
            # check if proper message logged
            return expected_msg in stdout

        # sshd don't flush its logs to syslog immediately
        cmd = ["journalctl", "-u", "sshd", f"--since={since}"]
        tasks.run_repeatedly(self.master, command=cmd, test=test_cb, timeout=60)

    def get_dirsrv_id(self):
        serverid = realm_to_serverid(self.master.domain.realm)
        return ("dirsrv@%s.service" % serverid)

    def test_pkispawn_log_is_present(self):
        """
        This testcase checks if pkispawn logged properly.
        It is a candidate from being moved out of test_commands.
        """
        result = self.master.run_command(
            ["ls", "/var/log/pki/"]
        )
        pkispawnlogfile = None
        for file in result.stdout_text.splitlines():
            if file.startswith("pki-ca-spawn"):
                pkispawnlogfile = file
                break
        assert pkispawnlogfile is not None
        pkispawnlogfile = os.path.sep.join(("/var/log/pki", pkispawnlogfile))
        pkispawnlog = self.master.get_file_contents(
            pkispawnlogfile, encoding='utf-8'
        )
        # Totally arbitrary. pkispawn debug logs tend to be > 10KiB.
        assert len(pkispawnlog) > 1024
        assert "DEBUG" in pkispawnlog
        assert "INFO" in pkispawnlog

    def test_password_lock_ldap_logs(self):
        """
        Test that when a user fails LDAP authentication while in lockout
        that it is logged.
        """
        user = 'ldapuser'
        password = 'Secret123'
        bad_password = 'foo'
        basedn = self.master.domain.basedn
        binddn = DN(f"uid={user},cn=users,cn=accounts,{basedn}")

        tasks.kinit_admin(self.master)
        tasks.create_active_user(
            self.master, user, password=password
        )

        serverid = realm_to_serverid(self.master.domain.realm)
        log_file = '/var/log/dirsrv/slapd-{}/errors'.format(serverid)

        logsize = len(self.master.get_file_contents(log_file))

        # Lock out the user on master
        for _i in range(0, 7):
            tasks.kinit_user(self.master, user, bad_password, raiseonerr=False)

        conn = self.master.ldap_connect()
        try:
            conn.simple_bind(binddn, f"{password}")
        except DatabaseError:
            # This is expected
            pass

        error_log = self.master.get_file_contents(log_file)[logsize:]

        assert b'Too many failed authentication attempts' in error_log

    def test_reset_password_unlock(self):
        """
        Test that when a user is also unlocked when their password
        is administratively reset.
        """
        user = 'tuser'
        original_passwd = 'Secret123'
        new_passwd = 'newPasswd123'
        bad_passwd = 'foo'

        tasks.kinit_admin(self.master)
        tasks.user_add(self.master, user, password=original_passwd)
        tasks.kinit_user(
            self.master, user,
            '{0}\n{1}\n{1}\n'.format(original_passwd, new_passwd)
        )

        # Lock out the user on master
        for _i in range(0, 7):
            tasks.kinit_user(self.master, user, bad_passwd, raiseonerr=False)

        tasks.kinit_admin(self.replicas[0])
        # Administrative reset on a different server
        self.replicas[0].run_command(
            ['ipa', 'passwd', user],
            stdin_text='{0}\n{0}\n'.format(original_passwd)
        )

        # Wait for the password update to be replicated from replicas[0]
        # to other servers
        ldap = self.replicas[0].ldap_connect()
        tasks.wait_for_replication(ldap)

        # The user can log in again
        tasks.kinit_user(
            self.master, user,
            '{0}\n{1}\n{1}\n'.format(original_passwd, new_passwd)
        )

    def test_certupdate_no_schema(self):
        """Test that certupdate without existing API schema.

           With no existing credentials the API schema download
           would cause the whole command to fail.
        """
        tasks.kdestroy_all(self.master)

        self.master.run_command(
            ["rm", "-rf",
             "/root/.cache/ipa/servers",
             "/root/.cache/ipa/schema"]
        )

        # It first has to retrieve schema then can run
        self.master.run_command(["ipa-certupdate"])

        # Run it again for good measure
        self.master.run_command(["ipa-certupdate"])

    def test_certupdate_force_server(self):
        """Test that certupdate works with a forced server.

           This is useful for running certupdate against a specific master,
           especially if replicas have different CA certs in a disaster
           recovery scenario.
        """
        tasks.kdestroy_all(self.master)

        # try with a correct server
        server = self.replicas[0].hostname
        result = self.master.run_command(
            ["ipa-certupdate", "--force-server", server]
        )
        stdstring = "Updating certificates from server %s" % server
        assert stdstring in result.stderr_text
        assert "The ipa-certupdate command was successful" \
            in result.stderr_text

        # try with a non-existent server
        non_server = 'non-' + server
        result = self.master.run_command(
            ["ipa-certupdate", "--force-server", non_server],
            raiseonerr=False
        )
        assert result.returncode != 0
        assert "cannot connect to 'ldap://%s:389" % non_server \
            in result.stderr_text

        # try with a turned off/inaccessible server
        self.replicas[0].run_command(["ipactl", "stop"])
        result = self.master.run_command(
            ["ipa-certupdate", "--force-server", server],
            raiseonerr=False
        )
        assert result.returncode != 0
        # Error may be either LDAP URI - Transport endpoint is not connected
        # or an HTTP URI - [Errno 111] Connection refused
        pattern = rf"cannot connect to .*{re.escape(server)}"
        error = r'\b(?:Transport endpoint is not connected|\
            Connection refused)\b'
        assert re.search(pattern,result.stderr_text)
        assert re.search(error, result.stderr_text)
        self.replicas[0].run_command(["ipactl", "start"])

    def test_proxycommand_invalid_shell(self):
        """Test that ssh works with a user with an invalid shell.

           Specifically for this use-case:
           # getent passwd test
           test:x:1001:1001::/home/test:/sbin/nologin
           # sudo -u user ssh -v root@ipa.example.test

           ruser is our restricted user
           tuser1 is a regular user we ssh to remotely as
        """
        password = 'Secret123'
        restricted_user = 'ruser'
        regular_user = 'tuser1'

        tasks.kinit_admin(self.master)
        tasks.user_add(self.master, restricted_user,
                       extra_args=["--shell", "/sbin/nologin"],
                       password=password)
        tasks.user_add(self.master, regular_user,
                       password=password)

        user_kinit = "{password}\n{password}\n{password}\n".format(
            password=password)
        self.master.run_command([
            'kinit', regular_user],
            stdin_text=user_kinit)
        self.master.run_command([
            'kinit', restricted_user],
            stdin_text=user_kinit)
        tasks.kdestroy_all(self.clients[0])
        tasks.clear_sssd_cache(self.clients[0])
        tasks.wait_for_sssd_domain_status_online(self.master)
        for host, user in (
                (self.clients[0], restricted_user),
                (self.master, regular_user)):
            tasks.run_repeatedly(
                host,
                command=['getent', 'passwd', user],
                test=lambda stdout, u=user: u in stdout,
                timeout=120,
            )

        # ssh as a restricted user to a user with a valid shell should
        # work
        self.clients[0].run_command(
            ['sudo', '-u', restricted_user,
             'sshpass', '-p', password,
             'ssh', '-v',
             '-o', 'StrictHostKeyChecking=no',
             'tuser1@%s' % self.master.hostname, 'cat /etc/hosts'],
        )

        # Some versions of nologin do not support the -c option.
        # ssh will still fail in a Match properly since it will return
        # non-zero but we don't get the account failure message.
        nologin = self.clients[0].run_command(
            ['nologin', '-c', '/bin/true',],
            raiseonerr=False
        )

        # ssh as a restricted user to a restricted user should fail
        result = self.clients[0].run_command(
            ['sudo', '-u', restricted_user,
             'sshpass', '-p', password,
             'ssh', '-v',
             '-o', 'StrictHostKeyChecking=no',
             'ruser@%s' % self.master.hostname, 'cat /etc/hosts'],
            raiseonerr=False
        )
        assert result.returncode == 1

        if 'invalid option' not in nologin.stderr_text:
            assert 'This account is currently not available' in \
                result.stdout_text

    def test_ipa_getkeytab_server(self):
        """
        Exercise the ipa-getkeytab server options

        This relies on the behavior that without a TGT
        ipa-getkeytab will quit and not do much of anything.

        A bogus keytab and principal are passed in to satisfy the
        minimum requirements.
        """
        tasks.kdestroy_all(self.master)

        # Pass in a server name to use
        result = self.master.run_command(
            [
                paths.IPA_GETKEYTAB,
                "-k",
                "/tmp/keytab",
                "-p",
                "foo",
                "-s",
                self.master.hostname,
                "-v",
            ], raiseonerr=False).stderr_text

        assert 'Using provided server %s' % self.master.hostname in result

        # Don't pass in a name, should use /etc/ipa/default.conf
        result = self.master.run_command(
            [
                paths.IPA_GETKEYTAB,
                "-k",
                "/tmp/keytab",
                "-p",
                "foo",
                "-v",
            ], raiseonerr=False).stderr_text

        assert (
            'Using server from config %s' % self.master.hostname
            in result
        )

        # Use DNS SRV lookup
        result = self.master.run_command(
            [
                paths.IPA_GETKEYTAB,
                "-k",
                "/tmp/keytab",
                "-p",
                "foo",
                "-s",
                "_srv_",
                "-v",
            ], raiseonerr=False).stderr_text

        assert 'Discovered server %s' % self.master.hostname in result

    def test_ipa_context_manager(self):
        """Exercise ipalib.api context manager and KRB5_CLIENT_KTNAME auth

        The example_cli.py script uses the context manager to connect and
        disconnect the global ipalib.api object. The test also checks whether
        KRB5_CLIENT_KTNAME env var automatically acquires a TGT.
        """
        host = self.clients[0]
        tasks.kdestroy_all(host)

        here = os.path.abspath(os.path.dirname(__file__))
        with open(os.path.join(here, "example_cli.py")) as f:
            contents = f.read()

        # upload script and run with Python executable
        script = "/tmp/example_cli.py"
        host.put_file_contents(script, contents)
        # Important: this test is date-sensitive and may fail if executed
        # around Feb 28 or Feb 29 on a leap year.
        # The previous tests are playing with the date by jumping in the
        # future and back to the (expected) current date but calling
        # date -s +15Years and then date -s -15Years doesn't
        # bring the date back to the original value if called around Feb 29.
        # As a consequence, client and server are not synchronized any more
        # and client API authentication may fail with the following error:
        # ipalib.errors.KerberosError:
        # No valid Negotiate header in server response
        # If you see this failure, just ignore and relaunch on March 1.
        result = host.run_command([sys.executable, script])

        # script prints admin account
        admin_princ = f"admin@{host.domain.realm}"
        assert admin_princ in result.stdout_text

        # verify that auto-login did use correct principal
        host_princ = f"host/{host.hostname}@{host.domain.realm}"
        result = host.run_command([paths.KLIST])
        assert host_princ in result.stdout_text

    def test_delete_last_enabled_admin(self):
        """
        The admin user may be disabled. Don't allow all other
        members of admins to be removed if the admin user is
        disabled which would leave the install with no
        usable admins users
        """
        user = 'adminuser2'
        passwd = 'Secret123'
        tasks.create_active_user(self.master, user, passwd)
        tasks.kinit_admin(self.master)
        self.master.run_command(['ipa', 'group-add-member', 'admins',
                                '--users', user])
        tasks.kinit_user(self.master, user, passwd)
        self.master.run_command(['ipa', 'user-disable', 'admin'])
        result = self.master.run_command(
            ['ipa', 'user-del', user],
            raiseonerr=False
        )
        self.master.run_command(['ipa', 'user-enable', 'admin'])
        tasks.kdestroy_all(self.master)

        assert result.returncode == 1
        assert 'cannot be deleted or disabled' in result.stderr_text

    def test_ipa_systemd_journal(self):
        """
        This testcase checks that administrative user credentials
        is not leaked to journald log
        """
        tasks.kinit_admin(self.master)
        tasks.kinit_admin(self.replicas[0])
        tasks.kinit_admin(self.clients[0])
        cmds = [
            ['/usr/sbin/ipa-adtrust-install', '-a',
             self.master.config.admin_password, '-U'],
            ['/usr/sbin/ipa-replica-manage', 'del',
             f"dummyhost.{self.master.domain.name}", '-p',
             self.master.config.dirman_password],
            ['/usr/sbin/ipa-csreplica-manage', 'del',
             f"dummyhost.{self.master.domain.name}", '-p',
             self.master.config.dirman_password],
            ['/usr/sbin/ipa-kra-install', '-p',
             self.master.config.dirman_password, '-U'],
            ['/usr/sbin/ipa-server-certinstall', '-k', '--pin',
             self.master.config.dirman_password, '-p',
             self.master.config.dirman_password, paths.KDC_CERT,
             paths.KDC_KEY]
        ]
        for cmd in cmds:
            self.master.run_command(cmd, raiseonerr=False)
            tasks.check_journal_does_not_contain_secret(
                self.master, cmd[0]
            )
        for cmd in cmds:
            self.replicas[0].run_command(cmd, raiseonerr=False)
            tasks.check_journal_does_not_contain_secret(
                self.replicas[0], cmd[0]
            )
        tasks.check_journal_does_not_contain_secret(
            self.clients[0], 'python3'
        )
        # Backup and restore IPA and check secrets are not leaked.
        backup_path = tasks.get_backup_dir(self.master)
        restore_cmd = (
            ['/usr/sbin/ipa-restore', '-p',
             self.master.config.dirman_password,
             backup_path, '-U']
        )
        self.master.run_command(restore_cmd)

        # re-initializing topology after restore
        for topo_suffix in 'domain', 'ca':
            topo_name = find_segment(self.master, self.replicas[0], topo_suffix)
            arg = ['ipa', 'topologysegment-reinitialize',
                   topo_suffix, topo_name]
            if topo_name.split('-to-', maxsplit=1)[0] != self.master.hostname:
                arg.append('--left')
            else:
                arg.append('--right')
            self.replicas[0].run_command(arg)

        # wait sometime for re-initialization
        tasks.wait_for_replication(self.replicas[0].ldap_connect())

        tasks.check_journal_does_not_contain_secret(
            self.master, restore_cmd[0]
        )
        # Checking for secrets in IPA server install
        tasks.check_journal_does_not_contain_secret(
            self.master, '/usr/sbin/ipa-server-install'
        )
        # Checking for secrets in IPA replica install
        tasks.check_journal_does_not_contain_secret(
            self.replicas[0], '/usr/sbin/ipa-replica-install'
        )

    def test_ipa_cacert_manage_duplicate_certsubject(self):
        """Test for ipa-cacert-manage install with duplicated
           certificate subjects. This relies on the behavior
           of NSS to show the certificates separately rather than
           lumping the duplicates together. This requires different
           validity periods, say 3 years + 1 day.
        """

        certfile = os.path.join(self.master.config.test_dir, 'chain.pem')
        self.master.put_file_contents(certfile, originalsubjectchain)
        result = self.master.run_command(
            [paths.IPA_CACERT_MANAGE, 'install', certfile])

        certs = self.master.run_command(
            [paths.IPA_CACERT_MANAGE, 'list'], raiseonerr=False
        ).stdout_text

        assert f"{interm_nick}  {intermediate_serial}" in certs

        certfile = os.path.join(self.master.config.test_dir, 'interm.pem')
        self.master.put_file_contents(certfile, duplicatesubject)
        result = self.master.run_command(
            [paths.IPA_CACERT_MANAGE, 'install', certfile])

        certs = self.master.run_command(
            [paths.IPA_CACERT_MANAGE, 'list'], raiseonerr=False
        ).stdout_text

        # If the duplicate subject certificates are not sufficiently
        # different in validity period, or prior to the this fix,
        # the test will fail because only one of the duplicately named
        # subject certificates will be visible: the second one (4097).
        assert f"{interm_nick}  {intermediate_serial}" in certs
        assert f"{interm_nick}  {duplicate_serial}" in certs

        # Make sure we can install the new certs systemwide
        # No assertions needed, it will work or it won't
        self.master.run_command(["ipa-certupdate"])

        # delete one of the duplicate subjects, no serial number
        result = self.master.run_command(
            ['ipa-cacert-manage', 'delete', interm_nick],
            raiseonerr=False
        )
        assert result.returncode == 1
        assert 'Multiple matching certificates' in result.stderr_text

        # delete one of the duplicate subjects by the serial number
        result = self.master.run_command(
            ['ipa-cacert-manage', 'delete', interm_nick,
             '--serial', intermediate_serial,],
            raiseonerr=False
        )
        assert result.returncode == 0

        certs = self.master.run_command(
            [paths.IPA_CACERT_MANAGE, 'list'], raiseonerr=False
        ).stdout_text

        assert f"{interm_nick}  {intermediate_serial}" not in certs
        assert f"{interm_nick}  {duplicate_serial}" in certs

    def test_ipa_force_server(self):
        """
        Test ipa command with --force-server option
        Do ping to a replica from the master, verify that the ipa tool
        connected to the replica
        """
        tasks.kinit_admin(self.master)
        replica = self.replicas[0]

        result = self.master.run_command(
            ["ipa", "--force-server", replica.hostname, "--debug", "ping"],
        )
        assert replica.hostname in result.stderr_text

        # test with invalid server
        failresult = self.master.run_command(
            ["ipa",
             "--force-server",
             '1' + str(replica.hostname),
             "--debug",
             "ping"],
            raiseonerr=False
        )
        assert '[Errno -2] Name or service not known' in failresult.stderr_text

        # test with not running valid server
        self.master.run_command(
            ["systemctl", "stop", "ipa"]
        )
        failresult = self.master.run_command(
            ["ipa",
             "--force-server",
             self.master.hostname,
             "--debug",
             "ping"],
            raiseonerr=False
        )
        assert '[Errno 111] Connection refused' in failresult.stderr_text
        self.master.run_command(
            ["systemctl", "start", "ipa"]
        )

    def test_expiration_date_post_2038(self, expire_password):
        """Test timestamps around and beyond krb5's 32-bit range.
        """
        testuser = 'testuser2038'
        pre_2038_user = 'testuser2037'
        reset_user = 'testuser2039reset'
        far_future_user = 'testuser2107'
        locked_user = 'testuser2039locked'
        lockout_group = 'testuser2038lockout'
        password = 'Secret@123'
        min_life_hours = 10 * 365 * 24
        fail_interval = 50 * 365 * 24 * 60 * 60
        base_dn = str(self.master.domain.basedn)

        tasks.kinit_admin(self.master)
        tasks.user_add(self.master, testuser, password=password)
        for user in (pre_2038_user, reset_user, far_future_user,
                     locked_user):
            tasks.user_add(self.master, user, password=password)

        # A post-2038 expiration is beyond the password policy maximum
        # life, which ipa-pwd-extop now rejects. A krbMaxPwdLife of 0
        # means "never expire" and imposes no cap, so lift the maximum
        # for these fixed dates.  A long minimum lifetime makes the
        # admin-reset exemption observable after the clock is moved.
        self.master.run_command(
            ['ipa', 'pwpolicy-mod', '--maxlife=0',
             '--minlife={}'.format(min_life_hours)],
        )
        try:
            self.master.run_command([
                'ipa', 'user-mod', testuser, '--password-expiration',
                '20381112175322Z',
            ])
            self.master.run_command([
                'ipa', 'user-mod', pre_2038_user, '--password-expiration',
                '20370101000000Z',
            ])
            self.master.run_command([
                'ipa', 'user-mod', far_future_user,
                '--password-expiration', '21070101000000Z',
            ])

            # Mark the reset user as an administrator reset by making
            # krbPasswordExpiration and krbLastPwdChange identical after
            # 2038.  The normalized values must compare equal as time_t.
            reset_dn = ('uid={user},cn=users,cn=accounts,{base_dn}'
                        .format(user=reset_user, base_dn=base_dn))
            reset_ldif = textwrap.dedent("""
                dn: {dn}
                changetype: modify
                replace: krbLastPwdChange
                krbLastPwdChange: 20390101000000Z
                -
                replace: krbPasswordExpiration
                krbPasswordExpiration: 20390101000000Z
                """).format(dn=reset_dn)
            tasks.ldapmodify_dm(self.master, reset_ldif)

            self.master.run_command(
                ['ipa', 'group-add', lockout_group])
            self.master.run_command([
                'ipa', 'pwpolicy-add', lockout_group,
                '--priority', '10',
                '--maxlife', '0',
                '--maxfail', '2',
                '--failinterval', str(fail_interval),
                '--lockouttime', '0',
            ])
            self.master.run_command([
                'ipa', 'group-add-member', lockout_group,
                '--users', locked_user,
            ])
            self.master.run_command([
                'ipa', 'user-mod', locked_user, '--password-expiration',
                '20500101000000Z',
            ])

            # A failed authentication after the last administrative
            # unlock must remain locked.  Comparing the wrapped signed
            # krb5_timestamp directly to the normalized time_t would make
            # the 2039 failure appear older than the 2037 unlock.
            locked_dn = ('uid={user},cn=users,cn=accounts,{base_dn}'
                         .format(user=locked_user, base_dn=base_dn))
            locked_ldif = textwrap.dedent("""
                dn: {dn}
                changetype: modify
                replace: krbLoginFailedCount
                krbLoginFailedCount: 1
                -
                replace: krbLastFailedAuth
                krbLastFailedAuth: 20390101000000Z
                -
                replace: krbLastAdminUnlock
                krbLastAdminUnlock: 20370101000000Z
                """).format(dn=locked_dn)
            tasks.ldapmodify_dm(self.master, locked_ldif)

            # krb5 timestamps end at 2106-02-07.  A later LDAP date must
            # be rejected by the KDB converter, not silently wrapped to an
            # earlier timestamp.
            result = self.master.run_command(
                ['kadmin.local', 'getprinc', far_future_user],
                raiseonerr=False)
            output = result.stdout_text + result.stderr_text
            assert result.returncode != 0, output
            assert far_future_user in output, output
        finally:
            self.master.run_command(
                ['ipa', 'pwpolicy-mod', '--maxlife=90', '--minlife=1'],
            )

        tasks.kdestroy_all(self.master)
        expire_password(self.master)

        def change_expired_password(user):
            new_password = "%s\n%s\n%s\n" % (password,
                                             password,
                                             password)
            result = tasks.kinit_user(self.master, user, new_password)
            output = result.stdout_text + result.stderr_text
            assert 'Password expired' in output, output

        # The current clock is after 2038.  The pre-2038 expiration
        # specifically checks ordering across the signed/unsigned timestamp
        # boundary.
        change_expired_password(testuser)
        change_expired_password(pre_2038_user)

        # The reset user's password is only seven years old, but the
        # matching expiration and last-change timestamps mean the
        # ten-year minimum lifetime must be bypassed.
        change_expired_password(reset_user)

        result = tasks.kinit_user(self.master, locked_user, 'WrongPassword1',
                                  raiseonerr=False)
        assert result.returncode != 0, result.stdout_text + result.stderr_text

        result = tasks.ldapsearch_dm(
            self.master, locked_dn, ['krbLoginFailedCount'], scope='base')
        assert 'krbLoginFailedCount: 2' in result.stdout_text, (
            result.stdout_text + result.stderr_text)

        result = tasks.kinit_user(self.master, locked_user, password,
                                  raiseonerr=False)
        output = result.stdout_text + result.stderr_text
        assert result.returncode != 0, output
        assert "client's credentials have been revoked" in output.lower(), (
            output)

        # This must be the last test in this class because it moves
        # time and uninstalls the server when it is finished.


class TestIPACommandWithoutReplica(IntegrationTest):
    """
    Execute tests with scenarios having only single
    IPA server and no replica
    """
    @classmethod
    def install(cls, mh):
        tasks.install_master(cls.master, setup_dns=True)

    def test_client_doesnot_throw_responsenotready_error(self):
        """
        This testcase checks that ipa command
        doesn't throw http.client.ResponseNotReady error
        when current users session is deleted from the cache
        """
        user = 'ipauser1'
        orig_pwd = 'Password123'

        tasks.kinit_admin(self.master)
        tasks.user_add(self.master, user, password=orig_pwd)
        # kinit as admin on ipa-server and run ipa command
        tasks.kinit_admin(self.master, raiseonerr=False)
        self.master.run_command(['ipa', 'user-show', "ipauser1"])
        # Delete the current user session cache on IPA server
        self.master.run_command(
            "rm -fv /run/ipa/ccaches/admin@{}-*".format(
                self.master.domain.realm
            )
        )
        # Run the command again after cache is removed
        self.master.run_command(['ipa', 'user-show', 'ipauser1'])

    def test_basesearch_compat_tree(self):
        """
        Test ldapsearch against compat tree is working
        This to ensure that ldapsearch with base scope is not failing.
        related: https://bugzilla.redhat.com/show_bug.cgi?id=1958909
        """
        version = self.master.run_command(
            ["rpm", "-qa", "--qf", "%{VERSION}", "slapi-nis"]
        )
        if tasks.get_platform(self.master) == "fedora" and parse_version(
                version.stdout_text) <= parse_version("0.56.7"):
            pytest.skip("Test requires slapi-nis with fix on fedora")
        tasks.kinit_admin(self.master)
        base_dn = str(self.master.domain.basedn)
        base = "cn=admins,cn=groups,cn=compat,{basedn}".format(basedn=base_dn)
        tasks.ldapsearch_dm(self.master, base, ldap_args=[], scope='sub')
        tasks.ldapsearch_dm(self.master, base, ldap_args=[], scope='base')

    def test_sid_generation(self):
        """
        Test SID generation

        Check that new users are created with a SID and PAC data is
        added in their Kerberos tickets.
        """
        user = "pacuser"
        passwd = "Secret123"

        try:
            # Create a nonadmin user
            tasks.create_active_user(
                self.master, user, passwd, first=user, last=user,
                krb5_trace=True)

            # Check SID is present in the new entry
            base_dn = str(self.master.domain.basedn)
            result = tasks.ldapsearch_dm(
                self.master,
                'uid={user},cn=users,cn=accounts,{base_dn}'.format(
                    user=user, base_dn=base_dn),
                ['ipantsecurityidentifier'],
                scope='base'
            )
            assert 'ipantsecurityidentifier' in result.stdout_text

            # Defaults: host/... principal for service
            # keytab in /etc/krb5.keytab
            self.master.run_command(["kinit", '-k'])
            result = self.master.run_command(
                [os.path.join(paths.LIBEXEC_IPA_DIR, "ipa-print-pac"),
                 "ticket", user],
                stdin_text=(passwd + '\n')
            )
            assert "PAC_DATA" in result.stdout_text
        finally:
            tasks.kinit_admin(self.master)
            self.master.run_command(['ipa', 'user-del', user])

    @pytest.fixture
    def cleanupgroups(self):
        """Fixture to remove any groups added as part of the tests.

           It isn't necessary to remove all groupss created.

           Ignore all errors.
        """
        yield
        for group in ["testgroup1", "testgroup2", "testgroup3"]:
            try:
                self.master.run_command(['ipa', 'group-del', group])
            except Exception:
                pass

    def test_sequence_processing_ipaexternalgroup(self, cleanupgroups):
        """Test for sequence processing failures

        Issues have been found for group_add sequence processing with
        server context. This test checks that groups have correct userclass
        when external is set to true or false with group-add.

        related: https://codeberg.org/freeipa/freeipa/issues/9349
        """
        user_code_script = textwrap.dedent("""
            from ipalib import api, errors
            api.bootstrap_with_global_options(context='server')
            api.finalize()
            api.Backend.ldap2.connect()

            api.Command["group_add"]("testgroup1", external=True)
            api.Command["group_add"]("testgroup2", external=False)
            result1 = api.Command["group_show"]("testgroup1", all=True)["result"] # noqa: E501
            result2 = api.Command["group_show"]("testgroup2", all=True)["result"] # noqa: E501
            print("'testgroup2' userclass: %s" % repr(result2["objectclass"]))
        """)
        self.master.put_file_contents("/tmp/reproducer1_code.py",
                                      user_code_script)
        result = self.master.run_command(['python3',
                                          '/tmp/reproducer1_code.py'])
        assert "ipaexternalgroup" not in result.stdout_text

    def test_sequence_processing_nonposix_group(self, cleanupgroups):
        """Test for sequence processing failures

        Issues have been found for group_add sequence processing with
        server context after creating a nonposix group. This test checks
        that all following group_add calls to add posix groups calls are
        not failing with missing attribute.

        related: https://codeberg.org/freeipa/freeipa/issues/9349
        """
        user_code_script2 = textwrap.dedent("""
            from ipalib import api, errors
            api.bootstrap_with_global_options(context='server')
            api.finalize()
            api.Backend.ldap2.connect()

            api.Command["group_add"]("testgroup1", nonposix=False)
            try:
                api.Command["group_add"]("testgroup2", nonposix=True)
            except Exception as e:
                print("testgroup2: %s" % e)
            try:
                api.Command["group_add"]("testgroup3", external=True)
            except Exception as e:
                print("testgroup3: %s" % e)
        """)
        self.master.put_file_contents("/tmp/reproducer2_code.py",
                                      user_code_script2)
        result = self.master.run_command(['python3',
                                          '/tmp/reproducer2_code.py'])
        assert "missing attribute" not in result.stdout_text

    def test_sidgen_task_continue_on_error(self):
        """Verify that SIDgen task continue even if it fails to assign sid
        scenario:
            - add a user with no uid (it will be auto-assigned inside
              the range)
            - add a user with uid 2000
            - add a user with no uid (it will be auto-assigned inside
              the range)
            - edit the first and 3rd users, remove the objectclass
              ipaNTUserAttrs and the attribute ipaNTSecurityIdentifier
            - run the sidgen task
            - verify that user1 and user3 have a ipaNTSecurityIdentifier
            - verify that old error message is not seen in dirsrv error log
            - verify that new error message is seen in dirsrv error log

        related: https://codeberg.org/freeipa/freeipa/issues/9618
        """
        test_user1 = 'test_user1'
        test_user2 = 'test_user2'
        test_user2000 = 'test_user2000'
        base_dn = str(self.master.domain.basedn)
        old_err_msg = 'Cannot add SID to existing entry'
        new_err_msg = r'Finished with [0-9]+ failures, please check the log'

        tasks.kinit_admin(self.master)
        tasks.user_add(self.master, test_user1)
        self.master.run_command(
            ['ipa', 'user-add', test_user2000,
             '--first', 'test', '--last', 'user',
             '--uid', '2000']
        )
        tasks.user_add(self.master, test_user2)

        for user in (test_user1, test_user2):
            entry_ldif = textwrap.dedent("""
                dn: uid={user},cn=users,cn=accounts,{base_dn}
                changetype: modify
                delete: ipaNTSecurityIdentifier
                -
                delete: objectclass
                objectclass: ipaNTUserAttrs
            """).format(
                user=user,
                base_dn=base_dn)
            tasks.ldapmodify_dm(self.master, entry_ldif)

        # run sidgen task
        self.master.run_command(
            ['ipa', 'config-mod', '--add-sids', '--enable-sid']
        )

        # ensure that sidgen have added the attr removed above
        for user in (test_user1, test_user2):
            result = tasks.ldapsearch_dm(
                self.master,
                'uid={user},cn=users,cn=accounts,{base_dn}'.format(
                    user=user, base_dn=base_dn),
                ['ipaNTSecurityIdentifier']
            )
            assert 'ipaNTSecurityIdentifier' in result.stdout_text

        dashed_domain = self.master.domain.realm.replace(".", '-')
        dirsrv_error_log = self.master.get_file_contents(
            paths.SLAPD_INSTANCE_ERROR_LOG_TEMPLATE % (dashed_domain),
            encoding='utf-8'
        )
        assert old_err_msg not in dirsrv_error_log
        assert re.search(new_err_msg, dirsrv_error_log)

    @pytest.fixture
    def update_ipaconfigstring(self):
        """
        This fixture stores the value of ipaconfigstring parameter
        and reverts to the initial value
        """
        ldap = self.master.ldap_connect()
        dn = DN(
            ("cn", "ipaconfig"), ('cn', 'etc'),
            self.master.domain.basedn
        )
        entry = ldap.get_entry(dn)
        val = entry.get("ipaconfigstring")
        yield

        # re-read the entry as the value may have been changed by the test
        entry = ldap.get_entry(dn)
        entry["ipaconfigstring"] = val
        ldap.update_entry(entry)

    def test_empty_ipaconfigstring(self, update_ipaconfigstring):
        """
        Test for https://codeberg.org/freeipa/freeipa/issues/9794

        Test that setting an empty ipaconfigstring does not fail.
        Subsequent calls to ipa subid-stats should also succeed.
        """
        self.master.run_command(['ipa', 'config-mod', "--ipaconfigstring="])
        self.master.run_command(['ipa', 'subid-stats'])

    def test_ipa_cacert_manage_prune(self):
        """Test for ipa-cacert-manage prune

           This twiddles with time so should be run last in the class.
        """

        certfile = os.path.join(self.master.config.test_dir, 'cert.pem')
        self.master.put_file_contents(certfile, isrgrootx1)
        result = self.master.run_command(
            [paths.IPA_CACERT_MANAGE, 'install', certfile])

        certs_before_prune = self.master.run_command(
            [paths.IPA_CACERT_MANAGE, 'list'], raiseonerr=False
        ).stdout_text

        assert isrgrootx1_nick in certs_before_prune

        # Jump in time to make sure the cert is expired
        self.master.run_command(['date', '-s', '+15Years'])
        result = self.master.run_command(
            [paths.IPA_CACERT_MANAGE, 'prune'], raiseonerr=False
        ).stdout_text
        self.master.run_command(['date', '-s', '-15Years'])

        assert isrgrootx1_nick in result

    def test_unique_krbcanonicalname(self):
        """Verify that the uniqueness for krbcanonicalname is working"""
        master = self.master

        base_dn = str(master.domain.basedn)
        hostname = master.hostname
        realm = master.domain.realm
        entry_ldif_template = textwrap.dedent("""
            dn: krbprincipalname={principal},cn=services,cn=accounts,{base_dn}
            changetype: add
            ipakrbprincipalalias: {principal}
            krbprincipalname: {principal}
            objectclass: ipakrbprincipal
            objectclass: ipaobject
            objectclass: ipaservice
            objectclass: krbprincipal
            objectclass: krbprincipalaux
            objectclass: top
            {canonical_line}
            managedby: fqdn={hostname},cn=computers,cn=accounts,{base_dn}
        """)
        tasks.kdestroy_all(master)
        master.run_command(
            ['kinit', '-kt', '/etc/krb5.keytab', f'host/{hostname}@{realm}'])
        args = [
            'ldapmodify',
            '-Y',
            'GSSAPI'
        ]

        # No entry other than the real admin or root may claim their
        # Kerberos name. The claim must be rejected regardless of
        # insignificant whitespace: the krbPrincipalMatch uniqueness guard
        # has to treat spaces the way every consumer of these attributes
        # does (the KDC principal lookup filter, the native
        # caseExactIA5Match equality matching and the SASL-to-DN identity
        # mapping all ignore leading/trailing spaces and collapse internal
        # runs per RFC 4517). Otherwise an enrolled host could take over
        # an identity the KDC canonicalizes to admin@realm (incomplete
        # fix of CVE-2025-4404 / CVE-2025-7493).
        for i, user in enumerate(['admin', 'root']):
            for j, canonical in enumerate([
                f'{user}@{realm}',
                f'{user}@{realm} ',
                f'{user}@{realm}  ',
                f' {user}@{realm}',
                f'  {user}@{realm} ',
            ]):
                principal = f'test{i}{j}/{hostname}@{realm}'
                if canonical != canonical.strip():
                    # LDIF parsers drop the spaces directly after the
                    # colon in plain values, which would silently erase
                    # the leading padding under test; the base64 form
                    # (RFC 2849) delivers the value byte-exact.
                    canonical_line = 'krbcanonicalname:: ' + \
                        base64.b64encode(canonical.encode()).decode()
                else:
                    canonical_line = f'krbcanonicalname: {canonical}'
                entry_ldif = entry_ldif_template.format(
                    base_dn=base_dn,
                    hostname=hostname,
                    principal=principal,
                    canonical_line=canonical_line)
                result = master.run_command(args, stdin_text=entry_ldif,
                                            raiseonerr=False)
                assert "entry with the same attribute value" in \
                    result.stderr_text
        tasks.kdestroy_all(master)

    def test_no_request_pac(self):
        # Try to use a TGT obtained without PAC
        # Should fail as the presence of the PAC when processing TGTs
        # provided by TGS-REQ is now enforced.
        hostname = self.master.hostname
        realm = self.master.domain.realm
        self.master.run_command([
            'kinit', '-kt', '/etc/krb5.keytab', f'host/{hostname}@{realm}',
            '--no-request-pac'
        ])
        result = self.master.run_command(
            ['kvno', f'ldap/{hostname}@{realm}'],
            raiseonerr=False
        )
        assert result.returncode == 1
        assert "PAC_MISSING" in result.stderr_text

    def test_session_oversized_body_returns_413(self):
        """
        Test that unauthenticated session endpoints reject oversized
        request bodies with HTTP 413 before any credential validation
        to prevent WSGI worker pool exhaustion.

        related: CVE-2026-86593
        """
        host = self.master.hostname
        endpoints = [
            'login_password',
            'change_password',
            'sync_token',
        ]
        # Generate a 2 MB file to exceed the 1 MB MAX_REQUEST_BODY_SIZE
        self.master.run_command([
            'bash', '-c',
            'printf "user=a&password=" > /tmp/oversized_body.txt '
            '&& dd if=/dev/zero bs=1024 count=2048 2>/dev/null '
            '| tr "\\0" "A" >> /tmp/oversized_body.txt'
        ])
        for endpoint in endpoints:
            result = self.master.run_command([
                paths.BIN_CURL,
                '-s',
                '-o', '/dev/null',
                '-w', '%{http_code}',
                '-X', 'POST',
                '-H', 'Content-Type: application/x-www-form-urlencoded',
                '-H', 'Accept: text/plain',
                '-H', 'Referer: https://{}/ipa'.format(host),
                '--cacert', paths.IPA_CA_CRT,
                '-d', '@/tmp/oversized_body.txt',
                'https://{}/ipa/session/{}'.format(host, endpoint),
            ])
            status_code = result.stdout_text.strip()
            assert status_code == '413', (
                'Expected HTTP 413 for oversized body on '
                '/ipa/session/{}, got {}'.format(endpoint, status_code)
            )
        self.master.run_command(['rm', '-f', '/tmp/oversized_body.txt'])


class TestIPAautomount(IntegrationTest):
    @classmethod
    def install(cls, mh):
        tasks.install_master(cls.master, setup_dns=True)

    def test_tofiles_orphan_keys(self):
        """
        Validate automountlocation-tofiles output

        automount in LDAP is difficult to keep straight so a client-side
        map generator was created.
        """
        tasks.kinit_admin(self.master)

        self.master.run_command(
            [
                'ipa',
                'automountmap-add', 'default',
                'auto.test'
            ]
        )
        self.master.run_command(
            [
                'ipa',
                'automountkey-add', 'default',
                'auto.test',
                '--key', '/test',
                '--info', 'nfs.example.com:/exports/test'
            ]
        )
        self.master.run_command(
            [
                'ipa',
                'automountkey-add', 'default',
                'auto.test',
                '--key', '/test2',
                '--info', 'nfs.example.com:/exports/test2'
            ]
        )
        result = self.master.run_command(
            [
                'ipa', 'automountlocation-tofiles', 'default'
            ]
        ).stdout_text
        assert '/test' in result
        assert '/test2' in result
