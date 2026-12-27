"""Is this member account the Identity Center delegated administrator?"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

from botocore.exceptions import ClientError

from cloudkeeper_preflight.session import create_client

_SSO_PRINCIPAL = "sso.amazonaws.com"
_PROBE_WORKERS = 6


def detect_idc_delegation(
    account_id: str,
    management_account_id: str | None,
    regions: list[str],
    session=None,
) -> tuple[dict, list[dict]]:
    """Return the delegation verdict and every instance the account can see."""
    errors: list[dict] = []

    delegated_services, ds_errors = _delegated_services(account_id, session)
    errors.extend(ds_errors)

    instances, probe_errors = _probe_instances(regions, session)
    errors.extend(probe_errors)

    org_instance = None
    account_instances: list[dict] = []
    seen: set[str] = set()
    for inst in instances:
        arn = inst["instance_arn"]
        if arn in seen:
            continue
        seen.add(arn)
        owner = inst.get("owner_account_id")
        if owner and owner == account_id:
            account_instances.append(inst)
        elif org_instance is None and (
            not management_account_id or owner in (None, management_account_id)
        ):
            org_instance = inst

    if delegated_services is not None:
        is_admin: bool | None = _SSO_PRINCIPAL in delegated_services
        source = "delegated_services"
    elif org_instance is not None:
        # Any member can list the org instance; only admins can read it.
        copies = [
            i for i in instances if i["instance_arn"] == org_instance["instance_arn"]
        ]
        is_admin, readable, admin_errors = _can_read_instance(copies, session)
        errors.extend(admin_errors)
        if readable is not None:
            org_instance = readable
        elif probe_errors:
            is_admin = None  # the primary may be in a Region we could not probe
        source = "instance_read" if is_admin is not None else None
    elif not probe_errors:
        is_admin = False
        source = "list_instances"
    else:
        is_admin = None
        source = None

    return {
        "is_idc_delegated_admin": is_admin,
        "source": source,
        "delegated_services": delegated_services,
        "org_instance": org_instance,
        "account_instances": account_instances,
    }, errors


def _delegated_services(
    account_id: str, session
) -> tuple[list[str] | None, list[dict]]:
    client = create_client("organizations", region="us-east-1", session=session)
    try:
        services: list[str] = []
        paginator = client.get_paginator("list_delegated_services_for_account")
        for page in paginator.paginate(AccountId=account_id):
            services.extend(
                s.get("ServicePrincipal")
                for s in page.get("DelegatedServices", [])
                if s.get("ServicePrincipal")
            )
        return sorted(services), []
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "ClientError")
        return None, [
            {
                "module": "idc_delegation",
                "service": "organizations",
                "operation": "ListDelegatedServicesForAccount",
                "code": code,
                "message": str(exc),
            }
        ]


_DENIED = {"AccessDenied", "AccessDeniedException"}


def _can_read_instance(
    copies: list[dict], session
) -> tuple[bool | None, dict | None, list[dict]]:
    """Try each Region holding the instance: only the primary answers this read."""
    errors: list[dict] = []
    for instance in copies:
        client = create_client("sso-admin", region=instance["region"], session=session)
        try:
            client.list_permission_sets(
                InstanceArn=instance["instance_arn"], MaxResults=1
            )
            return True, instance, []
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "ClientError")
            if code in _DENIED:
                continue
            errors.append(
                {
                    "module": "idc_delegation",
                    "service": "sso-admin",
                    "operation": "ListPermissionSets",
                    "region": instance["region"],
                    "code": code,
                    "message": str(exc),
                }
            )
    return (None if errors else False), None, errors


def _probe_instances(regions: list[str], session) -> tuple[list[dict], list[dict]]:
    if not regions:
        return [], []

    def probe(region: str) -> tuple[list[dict], dict | None]:
        try:
            client = create_client("sso-admin", region=region, session=session)
            found = client.list_instances().get("Instances", [])
        except ClientError as exc:
            return [], {
                "module": "idc_delegation",
                "service": "sso-admin",
                "operation": "ListInstances",
                "region": region,
                "code": exc.response.get("Error", {}).get("Code", "ClientError"),
                "message": str(exc),
            }
        return [
            {
                "region": region,
                "instance_arn": i.get("InstanceArn"),
                "identity_store_id": i.get("IdentityStoreId"),
                "owner_account_id": i.get("OwnerAccountId"),
                "status": i.get("Status"),
            }
            for i in found
            if i.get("InstanceArn")
        ], None

    instances: list[dict] = []
    errors: list[dict] = []
    with ThreadPoolExecutor(max_workers=min(len(regions), _PROBE_WORKERS)) as executor:
        for found, err in executor.map(probe, sorted(regions)):
            instances.extend(found)
            if err is not None:
                errors.append(err)
    return instances, errors
