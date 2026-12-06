"""Reject pre-existing cohort imports in the fresh-only distribution.

Fresh nodes enroll their own accounts and retain their own lifecycle records.
Importing a historical lab's policy/history is deliberately unsupported.
"""
FILENAME = 'managed-expiry-history.json'
POLICY_KEY = 'managedExpiryHistorySha256'


def load(policy, state, current, *, pending=None):
    raise ValueError('FRESH_INSTALL_HISTORICAL_IMPORT_UNSUPPORTED')
