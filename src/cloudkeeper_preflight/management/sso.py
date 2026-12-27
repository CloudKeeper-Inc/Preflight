from __future__ import annotations

from concurrent.futures import CancelledError, ThreadPoolExecutor, as_completed

from botocore.exceptions import BotoCoreError, ClientError

from cloudkeeper_preflight.session import create_client
from cloudkeeper_preflight.util.pagination import paginate, paginate_with_token

_ASSIGNMENT_FANOUT_WORKERS = 20
_TOP_LEVEL_FANOUT_WORKERS = 4
_APPLICATION_FANOUT_WORKERS = 8

# ApplicationProviderArns starting with these prefixes are the AWS-managed
# application providers (SageMaker Studio, QuickSight, etc.). Customer-managed
# SAML 2.0 / OAuth 2.0 applications use `.../custom` or `.../custom-saml`.
# Prefixes MUST be lowercase — `_is_customer_managed` normalises input via
# `.lower()` before comparison.
_AWS_MANAGED_PROVIDER_PREFIXES = (
    "arn:aws:sso::aws:applicationprovider/sagemaker",
    "arn:aws:sso::aws:applicationprovider/quicksight",
    "arn:aws:sso::aws:applicationprovider/awsmanagedapplication",
)
_CUSTOMER_MANAGED_PROVIDER_MARKERS = ("custom",)


def assess_sso(
    accounts: list[dict],
    regions: list[str],
    session=None,
    *,
    located: tuple[str | None, list[dict]] | None = None,
    management_account_id: str | None = None,
    delegated_admin: bool = False,
) -> tuple[dict, list[dict]]:
    """Count-only IAM Identity Center inventory.

    Discovers the SSO region (parallel probe), resolves the instance's primary
    Region, then counts users, groups, permission sets, and account assignments
    there. A count that could not be fetched is None, never 0, and the reason
    is in the returned errors. No per-principal detail is
    collected — onboarding only needs the magnitudes, and the detail pull was
    by far the most expensive part of Phase 1 (a describe + four policy calls
    per permission set, plus a memberships call per group).

    `located` is a `find_sso_region` result the caller already has; passing it
    skips the probe. Its errors are carried into this function's errors.

    `management_account_id` picks the organization instance when the Region
    also holds an account-level one. `delegated_admin=True` is the read from
    the Identity Center delegated administrator (`--linked-account-mode`): it
    cannot see assignments in the management account, so that account is left
    out of the count and listed in `unreadable_accounts`, and assignments are
    counted only on the accounts each permission set is provisioned to.

    Returns `{'enabled': False}` if no SSO instance exists.
    """
    errors: list[dict] = []

    sso_region, find_errors = (
        located if located is not None else find_sso_region(regions, session)
    )
    errors.extend(find_errors)
    if not sso_region:
        return {"enabled": False}, errors

    sso_client = create_client("sso-admin", region=sso_region, session=session)

    try:
        instances = sso_client.list_instances().get("Instances", [])
    except ClientError as exc:
        errors.append(_err("ListInstances", exc, region=sso_region))
        return {"enabled": False}, errors
    if not instances:
        return {"enabled": False}, errors

    instance = _pick_org_instance(instances, management_account_id)
    if instance is None:
        return {"enabled": False}, errors
    instance_arn = instance["InstanceArn"]
    identity_store_id = instance["IdentityStoreId"]

    primary_region, replica_regions, region_errs = _resolve_primary_region(
        sso_client, instance_arn
    )
    errors.extend(region_errs)
    if primary_region and primary_region != sso_region:
        sso_region = primary_region
        sso_client = create_client("sso-admin", region=sso_region, session=session)
    identity_client = create_client("identitystore", region=sso_region, session=session)

    with ThreadPoolExecutor(max_workers=_TOP_LEVEL_FANOUT_WORKERS) as executor:
        users_future = executor.submit(_count_users, identity_client, identity_store_id)
        groups_future = executor.submit(_count_groups, identity_client, identity_store_id)
        psets_future = executor.submit(
            _list_permission_set_arns, sso_client, instance_arn
        )
        apps_future = executor.submit(_scan_applications, sso_client, instance_arn)

        (user_count, scim_user_count), user_errs = users_future.result()
        group_count, group_errs = groups_future.result()
        permission_set_arns, pset_errs = psets_future.result()
        applications, app_errs = apps_future.result()

    errors.extend(user_errs)
    errors.extend(group_errs)
    errors.extend(pset_errs)
    errors.extend(app_errs)

    account_ids = [a["account_id"] for a in (accounts or [])]
    unreadable: list[str] = []
    if delegated_admin and management_account_id:
        unreadable = [management_account_id]
        account_ids = [a for a in account_ids if a != management_account_id]
    if delegated_admin:
        assignment_count, by_account, assignment_errs = _count_provisioned_assignments(
            sso_client, instance_arn, account_ids, permission_set_arns
        )
    else:
        assignment_count, by_account, assignment_errs = _count_account_assignments(
            sso_client, instance_arn, account_ids, permission_set_arns
        )
    errors.extend(assignment_errs)

    customer_managed_count = sum(
        1 for a in applications if a.get("is_customer_managed")
    )

    return {
        "enabled": True,
        "region": sso_region,
        "replica_regions": replica_regions,
        "instance_arn": instance_arn,
        "identity_store_id": identity_store_id,
        "owner_account_id": instance.get("OwnerAccountId"),
        "read_from": "delegated_admin" if delegated_admin else "management_account",
        "user_count": user_count,
        "scim_provisioned_user_count": scim_user_count,
        "group_count": group_count,
        "permission_set_count": (
            len(permission_set_arns) if permission_set_arns is not None else None
        ),
        "account_assignment_count": assignment_count,
        "assignments_by_account": by_account,
        "unreadable_accounts": unreadable,
        "enabled_application_count": len(applications),
        "customer_managed_application_count": customer_managed_count,
        "enabled_applications": applications,
    }, errors


def _pick_org_instance(
    instances: list[dict], management_account_id: str | None
) -> dict | None:
    """The organization instance among those a Region lists."""
    if not instances:
        return None
    if not management_account_id:
        return instances[0]
    owned = [i for i in instances if i.get("OwnerAccountId") == management_account_id]
    if owned:
        return owned[0]
    if all(not i.get("OwnerAccountId") for i in instances):
        return instances[0]
    return None


def sso_confirmed_absent(located: tuple[str | None, list[dict]]) -> bool:
    """True only when every region answered and none holds an SSO instance.

    A probe that errored (a denial, a throttle) is not evidence of absence, so
    callers gating Identity Center-dependent scans on this keep scanning then.
    """
    sso_region, errors = located
    return sso_region is None and not errors


def find_sso_region(
    regions: list[str], session=None
) -> tuple[str | None, list[dict]]:
    """Parallel-probe each region for an SSO instance. Returns the first hit."""
    if not regions:
        return None, []

    errors: list[dict] = []

    def probe(region: str) -> str | None:
        try:
            client = create_client("sso-admin", region=region, session=session)
            instances = client.list_instances().get("Instances", [])
            return region if instances else None
        except ClientError as exc:
            errors.append(_err("ListInstances", exc, region=region))
            return None

    found: str | None = None
    max_workers = min(len(regions), 6)
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = {executor.submit(probe, r): r for r in regions}
        for future in as_completed(futures):
            # After the first hit we cancel the rest; as_completed still yields
            # cancelled futures and `.result()` on those raises CancelledError.
            try:
                result = future.result()
            except CancelledError:
                continue
            if result and not found:
                found = result
                # Best-effort cancellation of pending probes; in-flight ones still finish.
                for f in futures:
                    f.cancel()
    return found, errors


def _resolve_primary_region(
    sso_client, instance_arn: str
) -> tuple[str | None, list[str] | None, list[dict]]:
    """Return (primary Region, other Regions) for a possibly replicated instance.

    A replicated instance answers ListInstances in every Region, but permission
    sets and account assignments are readable only in the primary. (None, None)
    means the lookup failed and the caller keeps the probed Region. BotoCoreError
    covers a boto3 too old to have ListRegions, where this is not a ClientError.
    """
    try:
        regions = paginate(
            sso_client, "list_regions", "Regions", InstanceArn=instance_arn
        )
    except ClientError as exc:
        return None, None, [_err("ListRegions", exc)]
    except BotoCoreError as exc:
        return None, None, [
            {
                "module": "sso",
                "operation": "ListRegions",
                "code": type(exc).__name__,
                "message": str(exc),
            }
        ]

    primary = next(
        (r.get("RegionName") for r in regions if r.get("IsPrimaryRegion")), None
    )
    if primary is None:
        return None, None, []
    replicas = sorted(
        r["RegionName"] for r in regions if r.get("RegionName") != primary
    )
    return primary, replicas, []


def _count_users(
    client, identity_store_id: str
) -> tuple[tuple[int | None, int | None], list[dict]]:
    """(all users, users provisioned by an external IdP over SCIM)."""
    try:
        users = paginate_with_token(
            client, "list_users", "Users", IdentityStoreId=identity_store_id
        )
    except ClientError as exc:
        return (None, None), [_err("ListUsers", exc)]
    scim = sum(1 for u in users if u.get("ExternalIds"))
    return (len(users), scim), []


def _count_groups(client, identity_store_id: str) -> tuple[int | None, list[dict]]:
    try:
        groups = paginate_with_token(
            client, "list_groups", "Groups", IdentityStoreId=identity_store_id
        )
    except ClientError as exc:
        return None, [_err("ListGroups", exc)]
    return len(groups), []


def _list_permission_set_arns(
    sso_client, instance_arn: str
) -> tuple[list[str] | None, list[dict]]:
    """Collect ARNs, not just a count — the assignment fan-out needs them.

    None means the listing failed, which is not the same as having none.
    """
    try:
        arns = paginate(
            sso_client,
            "list_permission_sets",
            "PermissionSets",
            InstanceArn=instance_arn,
        )
    except ClientError as exc:
        return None, [_err("ListPermissionSets", exc)]
    return arns, []


def _count_account_assignments(
    sso_client,
    instance_arn: str,
    account_ids: list[str],
    permission_set_arns: list[str] | None,
) -> tuple[int | None, dict[str, int | None], list[dict]]:
    """Fan out across (account_id, permission_set_arn) pairs, summing the hits.

    Returns (total, per-account counts, errors). The total is None when it is
    unknown: the inputs were unavailable or a pair failed, so a partial sum
    would understate it. A per-account count is None when one of that
    account's pairs failed.
    """
    if not account_ids or permission_set_arns is None:
        return None, {}, []
    pairs = [(a, p) for a in account_ids for p in permission_set_arns]
    return _sum_pairs(sso_client, instance_arn, account_ids, pairs, [])


def _count_provisioned_assignments(
    sso_client,
    instance_arn: str,
    account_ids: list[str],
    permission_set_arns: list[str] | None,
) -> tuple[int | None, dict[str, int | None], list[dict]]:
    """Count assignments only where a permission set is provisioned."""
    if not account_ids or permission_set_arns is None:
        return None, {}, []

    readable = set(account_ids)
    errors: list[dict] = []

    def provisioned(ps_arn: str) -> tuple[str, list[str] | None, dict | None]:
        try:
            ids = paginate(
                sso_client,
                "list_accounts_for_provisioned_permission_set",
                "AccountIds",
                InstanceArn=instance_arn,
                PermissionSetArn=ps_arn,
            )
            return ps_arn, ids, None
        except ClientError as exc:
            return ps_arn, None, _err(
                "ListAccountsForProvisionedPermissionSet",
                exc,
                permission_set_arn=ps_arn,
            )

    pairs: list[tuple[str, str]] = []
    if permission_set_arns:
        workers = min(len(permission_set_arns), _ASSIGNMENT_FANOUT_WORKERS)
        with ThreadPoolExecutor(max_workers=workers) as executor:
            for ps_arn, ids, err in executor.map(provisioned, permission_set_arns):
                if err is not None:
                    errors.append(err)
                    pairs.extend((a, ps_arn) for a in account_ids)
                    continue
                pairs.extend((a, ps_arn) for a in ids if a in readable)

    total, by_account, pair_errors = _sum_pairs(
        sso_client, instance_arn, account_ids, pairs, []
    )
    return total, by_account, errors + pair_errors


def _sum_pairs(
    sso_client,
    instance_arn: str,
    account_ids: list[str],
    pairs: list[tuple[str, str]],
    errors: list[dict],
) -> tuple[int | None, dict[str, int | None], list[dict]]:
    by_account: dict[str, int | None] = {a: 0 for a in account_ids}
    if not pairs:
        return 0, by_account, errors

    def fetch(pair: tuple[str, str]) -> tuple[str, int, dict | None]:
        account_id, ps_arn = pair
        try:
            items = paginate(
                sso_client,
                "list_account_assignments",
                "AccountAssignments",
                InstanceArn=instance_arn,
                AccountId=account_id,
                PermissionSetArn=ps_arn,
            )
            return account_id, len(items), None
        except ClientError as exc:
            return account_id, 0, _err(
                "ListAccountAssignments",
                exc,
                account_id=account_id,
                permission_set_arn=ps_arn,
            )

    failed = False
    total = 0
    workers = min(len(pairs), _ASSIGNMENT_FANOUT_WORKERS)
    with ThreadPoolExecutor(max_workers=workers) as executor:
        for account_id, count, err in executor.map(fetch, pairs):
            if err is not None:
                errors.append(err)
                failed = True
                by_account[account_id] = None
                continue
            total += count
            if by_account.get(account_id) is not None:
                by_account[account_id] = by_account.get(account_id, 0) + count
    return (None if failed else total), by_account, errors


def _scan_applications(
    sso_client, instance_arn: str
) -> tuple[list[dict], list[dict]]:
    """List every application on the IdC instance, then for each ENABLED one
    fetch its principal counts and assignment-required flag.

    Only enabled applications are returned — disabled ones don't need
    migration attention. Every enabled application needs to be re-registered
    on the new SSO at cutover regardless of provider (AWS-managed apps like
    SageMaker Studio do NOT transfer automatically). The `is_customer_managed`
    flag on each entry is a hint for analysts distinguishing SAML / OAuth
    apps the customer added themselves from AWS-managed integrations, but
    both categories require attention at cutover.
    """
    errors: list[dict] = []

    try:
        applications = paginate(
            sso_client,
            "list_applications",
            "Applications",
            InstanceArn=instance_arn,
        )
    except ClientError as exc:
        return [], [_err("ListApplications", exc)]

    enabled = [a for a in applications if a.get("Status") == "ENABLED"]
    if not enabled:
        return [], errors

    def enrich(app: dict) -> tuple[dict, list[dict]]:
        app_arn = app.get("ApplicationArn")
        provider_arn = app.get("ApplicationProviderArn") or ""
        app_errors: list[dict] = []

        try:
            assignments = paginate(
                sso_client,
                "list_application_assignments",
                "ApplicationAssignments",
                ApplicationArn=app_arn,
            )
        except ClientError as exc:
            app_errors.append(
                _err(
                    "ListApplicationAssignments",
                    exc,
                    application_arn=app_arn,
                )
            )
            assignments = []

        user_count = sum(
            1 for a in assignments if a.get("PrincipalType") == "USER"
        )
        group_count = sum(
            1 for a in assignments if a.get("PrincipalType") == "GROUP"
        )

        try:
            config = sso_client.get_application_assignment_configuration(
                ApplicationArn=app_arn
            )
            assignment_required = bool(config.get("AssignmentRequired", True))
        except ClientError as exc:
            app_errors.append(
                _err(
                    "GetApplicationAssignmentConfiguration",
                    exc,
                    application_arn=app_arn,
                )
            )
            assignment_required = True

        return {
            "application_arn": app_arn,
            "name": app.get("Name"),
            "description": app.get("Description"),
            "application_provider_arn": provider_arn,
            "is_customer_managed": _is_customer_managed(provider_arn),
            "status": app.get("Status"),
            "visibility": (app.get("PortalOptions") or {}).get("Visibility"),
            "assignment_required": assignment_required,
            "assigned_user_count": user_count,
            "assigned_group_count": group_count,
        }, app_errors

    enriched: list[dict] = []
    workers = min(len(enabled), _APPLICATION_FANOUT_WORKERS)
    with ThreadPoolExecutor(max_workers=workers) as executor:
        for entry, entry_errors in executor.map(enrich, enabled):
            enriched.append(entry)
            errors.extend(entry_errors)

    enriched.sort(key=lambda a: ((a.get("name") or "").lower(), a.get("application_arn") or ""))
    return enriched, errors


def _is_customer_managed(provider_arn: str) -> bool:
    """Heuristic: AWS-managed providers use known service-name prefixes; the
    generic customer-managed SAML / OAuth apps use `.../custom*`. Anything
    that isn't clearly AWS-managed is treated as customer-managed — bias
    toward surfacing than silently dropping.
    """
    if not provider_arn:
        return False
    lowered = provider_arn.lower()
    if any(lowered.startswith(p) for p in _AWS_MANAGED_PROVIDER_PREFIXES):
        return False
    if any(marker in lowered for marker in _CUSTOMER_MANAGED_PROVIDER_MARKERS):
        return True
    # Unknown provider — surface it as customer-managed so an analyst looks.
    return True


def _err(operation: str, exc: ClientError, **extra) -> dict:
    payload = {
        "module": "sso",
        "operation": operation,
        "code": exc.response.get("Error", {}).get("Code", "ClientError"),
        "message": str(exc),
    }
    payload.update(extra)
    return payload
