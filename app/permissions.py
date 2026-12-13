"""Permission point registry: the single source of truth for the RBAC matrix.

The 31 denied points are derived, never hard-coded, so adding a point to the
registry automatically adds a regression case. ``IAM_FAULT=registry_drop``
removes one business point on purpose: the red-control run then proves the
suite notices a drifting registry instead of silently shrinking.
"""
from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class PermissionPoint:
    """One addressable permission code with the module that owns it."""

    code: str
    module: str
    description: str


def _p(code: str, module: str, description: str) -> PermissionPoint:
    return PermissionPoint(code=code, module=module, description=description)


_REGISTRY: tuple[PermissionPoint, ...] = (
    # --- allowed for the org-level System Administrator (5) ---
    _p("iam.user.read", "iam", "Read employee and member profiles of the org"),
    _p("iam.user.manage", "iam", "Invite, activate and deactivate employees"),
    _p("iam.role.assign", "iam", "Assign or revoke roles inside the org"),
    _p("sys.config.manage", "sys", "Manage org level configuration"),
    _p("audit.log.read", "audit", "Read the append-only audit trail"),
    # --- business data: CRM (6) ---
    _p("crm.account.read", "crm", "Read member enterprise accounts"),
    _p("crm.account.manage", "crm", "Create or edit member enterprise accounts"),
    _p("crm.contact.read", "crm", "Read contact persons of member enterprises"),
    _p("crm.contact.manage", "crm", "Create or edit contact persons"),
    _p("crm.deal.read", "crm", "Read the deal ledger"),
    _p("crm.deal.manage", "crm", "Book or settle deals"),
    # --- opportunity pipeline (4) ---
    _p("opp.pipeline.read", "opp", "Read the opportunity pipeline"),
    _p("opp.pipeline.manage", "opp", "Move opportunities between stages"),
    _p("opp.opportunity.read", "opp", "Read opportunity detail"),
    _p("opp.opportunity.manage", "opp", "Create or edit opportunities"),
    # --- lead generation (4) ---
    _p("lead.list.read", "lead", "Read the lead pool"),
    _p("lead.list.manage", "lead", "Import or edit the lead pool"),
    _p("lead.score.read", "lead", "Read lead scores"),
    _p("lead.convert.execute", "lead", "Convert a lead into an opportunity"),
    # --- remaining IAM administration (4) ---
    _p("iam.role.read", "iam", "Read role definitions and their permissions"),
    _p("iam.org.manage", "iam", "Manage org profile and ownership"),
    _p("iam.site.manage", "iam", "Manage clubs (sites) inside the org"),
    _p("iam.apikey.manage", "iam", "Issue or revoke integration API keys"),
    # --- system administration beyond config (2) ---
    _p("sys.billing.manage", "sys", "Manage billing and settlement accounts"),
    _p("sys.integration.manage", "sys", "Manage outbound integrations"),
    # --- audit beyond read (1) ---
    _p("audit.log.purge", "audit", "Purge audit entries"),
    # --- knowledge base and SOP workbench (3) ---
    _p("kb.article.read", "kb", "Read knowledge base articles"),
    _p("kb.article.manage", "kb", "Write knowledge base articles"),
    _p("kb.sop.publish", "kb", "Publish SOP documents"),
    # --- resource matching (2) ---
    _p("match.request.read", "match", "Read resource matching requests"),
    _p("match.request.manage", "match", "Pair matching requests with resources"),
    # --- member portal (2) ---
    _p("portal.member.read", "portal", "Read member portal accounts"),
    _p("portal.member.manage", "portal", "Manage member portal accounts"),
    # --- management dashboard (2) ---
    _p("dash.metric.read", "dash", "Read dashboard metrics"),
    _p("dash.report.export", "dash", "Export dashboard reports"),
    # --- AI assist (1) ---
    _p("ai.assist.invoke", "ai", "Invoke AI assisted drafting tools"),
)

ALLOWED: tuple[str, ...] = tuple(sorted((
    "iam.user.read",
    "iam.user.manage",
    "iam.role.assign",
    "sys.config.manage",
    "audit.log.read",
)))

BIZ_PREFIXES: tuple[str, ...] = ("crm.", "opp.", "lead.")


def registry_codes(points: tuple[PermissionPoint, ...] | None = None) -> frozenset[str]:
    """Return the code set of a registry snapshot."""
    snapshot = _REGISTRY if points is None else points
    return frozenset(point.code for point in snapshot)


def denied_codes(allowed: tuple[str, ...] = ALLOWED,
                 points: tuple[PermissionPoint, ...] | None = None) -> tuple[str, ...]:
    """Everything in the registry that the role must NOT reach, sorted."""
    return tuple(sorted(registry_codes(points) - set(allowed)))


def biz_denied(codes: tuple[str, ...] | frozenset[str]) -> tuple[str, ...]:
    """Filter a code collection down to the crm./opp./lead. business points."""
    return tuple(sorted(code for code in codes if code.startswith(BIZ_PREFIXES)))


if os.environ.get("IAM_FAULT") == "registry_drop":
    # Red-control switch: silently drop one business point from the registry.
    _REGISTRY = tuple(p for p in _REGISTRY if p.code != "crm.deal.manage")

REGISTRY: tuple[PermissionPoint, ...] = _REGISTRY
REGISTRY_CODES: frozenset[str] = registry_codes(REGISTRY)
REGISTRY_BY_CODE: dict[str, PermissionPoint] = {p.code: p for p in REGISTRY}
DENIED: tuple[str, ...] = denied_codes()
BIZ_DENIED: tuple[str, ...] = biz_denied(DENIED)
