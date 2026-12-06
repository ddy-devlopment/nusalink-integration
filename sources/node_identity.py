"""Machine-bound identity for fresh installations only."""
import ipaddress
import re
import uuid

PROFILE = 'fresh-vendor-v1'


def validate(policy, machine_id):
    if not isinstance(policy, dict) or policy.get('machineId') != machine_id:
        raise ValueError('NODE_IDENTITY_MISMATCH')
    if policy.get('installationProfile') != PROFILE:
        raise ValueError('NODE_INSTALLATION_PROFILE_REQUIRED')
    if not isinstance(machine_id, str) or not re.fullmatch('[0-9a-f]{32}', machine_id) or machine_id == '0' * 32:
        raise ValueError('NODE_MACHINE_ID_INVALID')
    try:
        address = ipaddress.IPv4Address(policy.get('host'))
        if not address.is_global or str(address) != policy['host']:
            raise ValueError()
        for name in ('nodeId', 'installationId'):
            if str(uuid.UUID(policy[name])) != policy[name]:
                raise ValueError()
    except (ValueError, TypeError, KeyError, AttributeError):
        raise ValueError('NODE_INSTALLATION_IDENTITY_INVALID') from None
    return policy['host']


def require_runtime(policy, machine_id, *, historical_machine=None):
    return validate(policy, machine_id)
