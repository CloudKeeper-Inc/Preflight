"""`--linked-account-mode`: assess one member account from inside it."""

from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor

from cloudkeeper_preflight.management.accounts import assess_accounts
from cloudkeeper_preflight.management.delegated_admins import assess_delegated_admins
from cloudkeeper_preflight.management.eks_access_scanner import scan_eks_access
from cloudkeeper_preflight.management.identity_center_scanner import (
    scan_identity_center_services,
)
from cloudkeeper_preflight.management.region_costs import select_assessment_regions
from cloudkeeper_preflight.management.resource_policy_scanner import (
    scan_resource_policies,
)
from cloudkeeper_preflight.management.sso import assess_sso
from cloudkeeper_preflight.member.iam_scanner import scan_iam
from cloudkeeper_preflight.member.idc_delegation import detect_idc_delegation
from cloudkeeper_preflight.member.idc_footprint import scan_idc_footprint
from cloudkeeper_preflight.member.ram_scanner import scan_member_ram
from cloudkeeper_preflight.util.org_id_matcher import OrgIdMatcher

RUN_MODE = "linked_account"

_MANAGEMENT_ONLY_SECTIONS: tuple[tuple[str, str], ...] = (
    ("policies", "Organization policies (SCPs, tag, backup, AI opt-out, chatbot)"),
    ("trusted_access", "Trusted access for AWS services"),
    ("service_configurations", "Organization-wide service configurations"),
    ("billing", "Organization billing and cost allocation tags"),
    ("cost_exports", "CUR and Data Exports"),
    ("seller_of_record", "Tax settings and seller of record"),
    ("budget_alerts", "Budgets"),
    ("stacksets", "StackSets"),
    ("config_aggregators", "Config aggregators"),
    ("eks_charges", "EKS charges"),
    ("fms_charges", "Firewall Manager charges"),
    ("ram_shares", "Management account RAM shares"),
    ("management_account_org_references", "Management account resource policies"),
)
_MANAGEMENT_ONLY_REASON = "readable only from the management account"
_NOT_DELEGATED_REASON = (
    "readable only from the management account or the Identity Center "
    "delegated administrator"
)


def run_linked_account_assessment(
    account_id: str,
    org: dict,
    org_errors: list[dict],
    enabled_regions: list[str],
) -> tuple[dict, list[dict], dict, list[dict], dict]:
    """Assess the caller's account. Returns the pieces `assemble_output` takes."""
    management_account_id = org.get("master_account_id")
    phase1_errors: list[dict] = list(org_errors)

    regions, account_regions, region_selection, region_errors = (
        select_assessment_regions(enabled_regions)
    )
    phase1_errors.extend(region_errors)
    scan_regions = account_regions.get(account_id) or regions

    matcher = OrgIdMatcher(org.get("org_id") or "", org.get("all_ou_ids") or [])

    member_errors: list[dict] = []
    account_result: dict = {
        "assessment_status": "success",
        "is_assessed_account": True,
        "regions_assessed": scan_regions,
        "region_scope": "per_account" if account_regions.get(account_id) else "org_wide",
    }

    with ThreadPoolExecutor(max_workers=7, thread_name_prefix="linked") as executor:
        delegation_f = executor.submit(
            detect_idc_delegation, account_id, management_account_id, enabled_regions
        )
        scans = {
            "iam": executor.submit(scan_iam, None, matcher),
            "resource_policies": executor.submit(
                scan_resource_policies,
                scan_regions,
                matcher,
                report_all_denials=True,
            ),
            "ram": executor.submit(scan_member_ram, None, scan_regions),
            "eks_access": executor.submit(scan_eks_access, scan_regions, matcher),
            "identity_center_services": executor.submit(
                scan_identity_center_services, scan_regions, matcher
            ),
            "identity_center_footprint": executor.submit(scan_idc_footprint),
        }

        delegation, delegation_errors = delegation_f.result()
        phase1_errors.extend(delegation_errors)
        is_admin = delegation.get("is_idc_delegated_admin") is True

        accounts: list[dict] = []
        delegated: list[dict] = []
        identity_center: dict
        if is_admin:
            accounts_f = executor.submit(
                assess_accounts,
                ou_tree=org.get("ou_tree") or [],
                root_id=org.get("root_id"),
            )
            da_f = executor.submit(assess_delegated_admins)
            accounts, accounts_errors = accounts_f.result()
            phase1_errors.extend(accounts_errors)
            delegated, da_errors = da_f.result()
            phase1_errors.extend(da_errors)
            identity_center = _inventory_from_delegated_admin(
                delegation, accounts, management_account_id, phase1_errors
            )
        else:
            identity_center = _not_readable(delegation)

        for name, future in scans.items():
            try:
                payload, errs = future.result()
            except Exception as exc:  # pragma: no cover - defensive
                member_errors.append(
                    {
                        "module": name,
                        "account_id": account_id,
                        "code": exc.__class__.__name__,
                        "message": str(exc),
                    }
                )
                continue
            account_result[name] = payload
            for e in errs:
                e.setdefault("account_id", account_id)
            member_errors.extend(errs)

    if member_errors:
        account_result["assessment_status"] = "partial"

    identity_center["account_instances"] = delegation.get("account_instances") or []
    identity_center["delegation"] = {
        "source": delegation.get("source"),
        "delegated_services": delegation.get("delegated_services"),
    }

    scope = _scope_limitations(
        is_admin=is_admin,
        identity_center=identity_center,
        accounts_read=bool(accounts),
    )

    phase1_results = {
        "organization": org,
        "region_selection": region_selection,
        "accounts": accounts,
        "delegated_admins": delegated,
        "sso": identity_center,
    }
    linked = {
        "run_mode": RUN_MODE,
        "assessed_account_id": account_id,
        "is_idc_delegated_admin": delegation.get("is_idc_delegated_admin"),
        "scope_limitations": scope,
    }
    return (
        phase1_results,
        phase1_errors,
        {account_id: account_result},
        member_errors,
        linked,
    )


def _inventory_from_delegated_admin(
    delegation: dict,
    accounts: list[dict],
    management_account_id: str | None,
    errors: list[dict],
) -> dict:
    org_instance = delegation.get("org_instance")
    if not org_instance:
        return {
            "enabled": None,
            "assessed": False,
            "reason": "organization instance not visible from this account",
        }
    sso, sso_errors = assess_sso(
        accounts,
        [org_instance["region"]],
        located=(org_instance["region"], []),
        management_account_id=management_account_id,
        delegated_admin=True,
    )
    errors.extend(sso_errors)
    if sso.get("permission_set_count") is None:
        return {
            "enabled": None,
            "assessed": False,
            "reason": "Identity Center inventory not readable from this account",
        }
    sso["assessed"] = True
    return sso


def _not_readable(delegation: dict) -> dict:
    if delegation.get("is_idc_delegated_admin") is None:
        reason = "could not determine whether this account is the delegated administrator"
    else:
        reason = "this account is not the Identity Center delegated administrator"
    return {"enabled": None, "assessed": False, "reason": reason}


def _scope_limitations(
    *, is_admin: bool, identity_center: dict, accounts_read: bool
) -> list[dict]:
    scope = [
        {"section": key, "label": label, "reason": _MANAGEMENT_ONLY_REASON}
        for key, label in _MANAGEMENT_ONLY_SECTIONS
    ]
    if not accounts_read:
        scope.append(
            {"section": "accounts", "label": "Organization account list", "reason": _NOT_DELEGATED_REASON}
        )
    if not is_admin:
        scope.append(
            {
                "section": "delegated_administrators",
                "label": "Delegated administrators",
                "reason": _NOT_DELEGATED_REASON,
            }
        )
    if not identity_center.get("assessed"):
        scope.append(
            {
                "section": "identity_center",
                "label": "Identity Center users, groups, permission sets and assignments",
                "reason": identity_center.get("reason") or _NOT_DELEGATED_REASON,
            }
        )
    return scope




def summarize_linked_run(
    account_id: str,
    phase1_results: dict,
    member_results: dict,
    member_errors: list[dict],
    linked: dict,
    elapsed: float,
) -> None:
    """Console summary for a linked-account run."""
    ic = phase1_results.get("sso") or {}
    acct = member_results.get(account_id) or {}
    fp = acct.get("identity_center_footprint") or {}
    iam = acct.get("iam") or {}
    rp = acct.get("resource_policies") or {}
    eks = acct.get("eks_access") or {}
    idc = acct.get("identity_center_services") or {}

    admin = linked.get("is_idc_delegated_admin")
    admin_text = {True: "yes", False: "no", None: "unknown"}[admin]
    print(f"  Identity Center delegated admin : {admin_text}")
    if ic.get("assessed") and ic.get("enabled"):
        print(
            f"  Identity Center   : region={ic.get('region')} users={_n(ic.get('user_count'))} "
            f"(SCIM {_n(ic.get('scim_provisioned_user_count'))}) groups={_n(ic.get('group_count'))} "
            f"permission_sets={_n(ic.get('permission_set_count'))} "
            f"assignments={_n(ic.get('account_assignment_count'))} "
            f"across {len(ic.get('assignments_by_account') or {})} account(s)"
        )
        unreadable = ic.get("unreadable_accounts") or []
        if unreadable:
            print(f"    not readable from here: {', '.join(unreadable)} (management account)")
    else:
        print(f"  Identity Center   : not assessed ({ic.get('reason')})")
    for inst in ic.get("account_instances") or []:
        print(f"    account-level instance in {inst.get('region')} (informational)")
    accounts = phase1_results.get("accounts") or []
    if accounts:
        print(f"  accounts          : {len(accounts)}")
    print(
        f"  footprint         : {_n(fp.get('reserved_sso_role_count'))} AWSReservedSSO role(s), "
        f"SAML provider {'present' if fp.get('sso_saml_provider_present') else 'absent' if fp.get('sso_saml_provider_present') is False else 'unknown'}"
    )
    print(
        f"  IAM               : {len(iam.get('roles_with_org_trust') or [])} trust, "
        f"{len(iam.get('policies_with_org_references') or [])} managed, "
        f"{len(iam.get('inline_policies_with_org_references') or [])} inline with org references"
    )
    rp_total = sum(len(v) for v in rp.values() if isinstance(v, list))
    print(f"  resource policies : {rp_total} matches")
    print(f"  RAM shares        : {len(acct.get('ram') or [])}")
    print(
        f"  EKS access entries: {len(eks.get('clusters_with_sso_access_entries') or [])} cluster(s) with SSO refs"
    )
    print(f"  IdC-coupled svcs  : {len(idc.get('coupled_resources') or [])} resource(s)")
    print(f"  not assessed      : {len(linked.get('scope_limitations') or [])} section(s)")
    print(f"  errors            : {len(member_errors)}")
    print(f"  elapsed           : {elapsed:.1f}s")


def _n(value) -> str:
    return "unknown" if value is None else str(value)
