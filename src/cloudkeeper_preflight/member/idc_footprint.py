"""Identity Center footprint inside one account: does this account use it?"""

from __future__ import annotations

import re

from botocore.exceptions import ClientError

from cloudkeeper_preflight.session import create_client
from cloudkeeper_preflight.util.pagination import paginate

_SSO_ROLE_PATH_PREFIX = "/aws-reserved/sso.amazonaws.com/"
_SSO_ROLE_NAME_PREFIX = "AWSReservedSSO_"
_SSO_SAML_PROVIDER_REGEX = re.compile(r":saml-provider/AWSSSO_[^/]*_DO_NOT_DELETE$")


def scan_idc_footprint(session=None) -> tuple[dict, list[dict]]:
    """Count Identity Center roles and check for its SAML provider."""
    client = create_client("iam", region="us-east-1", session=session)
    errors: list[dict] = []

    role_count: int | None
    try:
        roles = paginate(
            client, "list_roles", "Roles", PathPrefix=_SSO_ROLE_PATH_PREFIX
        )
        role_count = sum(
            1 for r in roles if (r.get("RoleName") or "").startswith(_SSO_ROLE_NAME_PREFIX)
        )
    except ClientError as exc:
        errors.append(_err("ListRoles", exc))
        role_count = None

    saml_present: bool | None
    try:
        providers = client.list_saml_providers().get("SAMLProviderList", [])
        saml_present = any(
            _SSO_SAML_PROVIDER_REGEX.search(p.get("Arn") or "") for p in providers
        )
    except ClientError as exc:
        errors.append(_err("ListSAMLProviders", exc))
        saml_present = None

    if role_count or saml_present:
        uses = True
    elif role_count == 0 and saml_present is False:
        uses = False
    else:
        uses = None

    return {
        "checked": True,
        "reserved_sso_role_count": role_count,
        "sso_saml_provider_present": saml_present,
        "uses_identity_center": uses,
    }, errors


def _err(operation: str, exc: ClientError) -> dict:
    return {
        "module": "idc_footprint",
        "service": "iam",
        "operation": operation,
        "code": exc.response.get("Error", {}).get("Code", "ClientError"),
        "message": str(exc),
    }
