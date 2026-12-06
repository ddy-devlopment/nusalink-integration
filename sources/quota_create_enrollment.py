"""Reject the historical fixture-only quota enrollment protocol.

Normal customer create uses managed_expiry_enrollment and bridge quota binding.
The separate fixture coordinator is not part of this fresh-node distribution.
"""


def handle(bridge, request, system=None):
    raise ValueError('FRESH_INSTALL_FIXTURE_ENROLLMENT_UNSUPPORTED')


def owned_guard(bridge):
    raise ValueError('FRESH_INSTALL_FIXTURE_ENROLLMENT_UNSUPPORTED')
