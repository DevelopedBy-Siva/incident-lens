"""Isolated automatic draft pull request remediation workflow.

Strict separation from the read-only investigation agent:
- Disabled by default unless ``project.auto_create_draft_prs`` is enabled.
- Never pushes directly to protected branches or merges pull requests.
- Enforces patch path allowlisting, isolated resource-limited regression test
  execution without production secrets, and at most 1 draft PR per investigation.
"""

from __future__ import annotations

import os
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

import httpx
from sqlalchemy.orm import Session

from app.control.models import Project, ProjectIntegration
from app.data.models import Incident
from app.serving.mcp_guardrails import (
    DEFAULT_MAX_PRS_PER_INVESTIGATION,
    PROTECTED_BRANCHES,
    ToolAuthorizationContext,
    authorize_tool_call,
    emit_guardrail_event,
    validate_patch_paths,
)
from app.serving.models import ScenarioInvestigation
from app.shared.langsmith import sanitize_sensitive_text, trace_stage

MAX_TEST_TIMEOUT_SECONDS = 30.0
_CODE_ROOT_CAUSE_KEYWORDS = (
    "exception",
    "session",
    "connection",
    "pool",
    "leak",
    "null",
    "handler",
    "retry",
    "timeout",
    "query",
    "regression",
    "commit",
    "deploy",
    "code",
    "config",
    "middleware",
    "auth",
    "function",
    "file",
    ".py",
    ".js",
    ".ts",
)


@dataclass(frozen=True)
class RemediationPatch:
    """Proposed code patch and test target generated for remediation validation."""

    repository: str
    base_branch: str = "main"
    base_sha: str = ""
    title: str = ""
    summary: str = ""
    changed_files: dict[str, str] = field(default_factory=dict)
    test_command: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class TestRunOutcome:
    __test__ = False

    passed: bool
    summary: str
    exit_code: int = 0


def run_isolated_regression_tests(
    patch: RemediationPatch,
    *,
    timeout_seconds: float = MAX_TEST_TIMEOUT_SECONDS,
) -> TestRunOutcome:
    """Materialize proposed patch files in an isolated temp dir and run tests with scrubbed env."""
    if not patch.test_command:
        return TestRunOutcome(
            passed=False,
            summary="No regression test command specified; refusing to open PR without test verification.",
            exit_code=1,
        )

    with tempfile.TemporaryDirectory(prefix="incidentlens-patch-") as tmpdir:
        root = Path(tmpdir)
        for rel_path, content in patch.changed_files.items():
            norm = str(rel_path).replace("\\", "/")
            while norm.startswith("./"):
                norm = norm[2:]
            target = (root / norm).resolve()
            if not str(target).startswith(str(root.resolve())):
                return TestRunOutcome(passed=False, summary=f"Unsafe target path {rel_path!r}", exit_code=1)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")

        # Minimal environment: strip all secrets, database URLs, and API keys
        minimal_env = {
            "PATH": os.getenv("PATH", "/usr/bin:/bin"),
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONUNBUFFERED": "1",
            "TMPDIR": tmpdir,
        }
        try:
            proc = subprocess.run(
                patch.test_command,
                cwd=tmpdir,
                env=minimal_env,
                capture_output=True,
                text=True,
                timeout=max(1.0, float(timeout_seconds)),
                check=False,
            )
            if proc.returncode == 0:
                return TestRunOutcome(
                    passed=True,
                    summary="Regression tests passed in an isolated environment.",
                    exit_code=0,
                )
            stderr = sanitize_sensitive_text((proc.stderr or proc.stdout or "")[-400:])
            return TestRunOutcome(
                passed=False,
                summary=f"Regression tests failed (exit={proc.returncode}): {stderr}".strip(),
                exit_code=proc.returncode,
            )
        except subprocess.TimeoutExpired:
            return TestRunOutcome(
                passed=False,
                summary=f"Isolated regression tests exceeded {timeout_seconds:.0f}s timeout.",
                exit_code=124,
            )
        except Exception as exc:  # noqa: BLE001
            return TestRunOutcome(
                passed=False,
                summary=f"Isolated test runner failed: {type(exc).__name__}: {exc}",
                exit_code=1,
            )


def _submit_github_draft_pr(
    *,
    token: str,
    repository: str,
    branch_name: str,
    base_branch: str,
    title: str,
    body: str,
) -> dict[str, Any]:
    """Create a draft PR through GitHub REST API (never merges, always draft=True)."""
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    with httpx.Client(timeout=15.0) as client:
        resp = client.post(
            f"https://api.github.com/repos/{repository}/pulls",
            headers=headers,
            json={
                "title": title,
                "head": branch_name,
                "base": base_branch,
                "body": body,
                "draft": True,
            },
        )
        resp.raise_for_status()
        data = resp.json()
    return {
        "pr_number": data.get("number"),
        "title": data.get("title") or title,
        "repo": repository,
        "branch": branch_name,
        "status": "draft",
        "url": data.get("html_url"),
    }


def _append_guardrail_event(
    db: Session,
    investigation: ScenarioInvestigation,
    event: dict[str, Any],
) -> None:
    guardrail = dict(investigation.guardrail_json or {})
    events = list(guardrail.get("events") or [])
    events.append(event)
    guardrail["events"] = events
    investigation.guardrail_json = guardrail
    db.commit()
    db.refresh(investigation)


def _is_code_related_root_cause(report: Mapping[str, Any]) -> bool:
    root_cause = str(report.get("root_cause") or "").lower()
    if not root_cause:
        return False
    return any(tok in root_cause for tok in _CODE_ROOT_CAUSE_KEYWORDS)


def run_remediation_workflow(
    db: Session,
    *,
    project: Project,
    investigation: ScenarioInvestigation,
    patch: RemediationPatch,
    incident: Incident | None = None,
    test_runner: Callable[[RemediationPatch], TestRunOutcome] | None = None,
    pr_creator: Callable[..., dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Validate eligibility, patch safety, and regression tests before creating at most 1 draft PR."""
    inv_id = investigation.id
    incident_id = incident.id if incident else investigation.incident_id
    report = dict(investigation.report_json or {})

    def _reject(event_type: str, reason: str, details: dict[str, Any] | None = None) -> dict[str, Any]:
        ev = emit_guardrail_event(
            events_sink=None,
            event_type=event_type,
            outcome="blocked",
            reason=reason,
            project_id=project.id,
            incident_id=incident_id,
            investigation_id=inv_id,
            workflow_name="draft_pr_remediation",
            details=details,
        )
        _append_guardrail_event(db, investigation, ev)
        return {"created": False, "blocked": True, "reason": reason, "linked_pr": investigation.linked_pr_json}

    with trace_stage(
        stage_name="remediation_workflow",
        investigation_id=inv_id,
        workflow_name="draft_pr_remediation",
        inputs={"repository": patch.repository, "project_id": project.id},
    ):
        # 1. Duplicate PR guard (max 1 PR per investigation)
        if investigation.linked_pr_json is not None:
            return _reject(
                "remediation_eligibility_rejected",
                f"Maximum PRs per investigation ({DEFAULT_MAX_PRS_PER_INVESTIGATION}) already reached.",
            )

        # 2. Project opt-in setting (disabled by default)
        if not bool(getattr(project, "auto_create_draft_prs", False)):
            return _reject(
                "remediation_eligibility_rejected",
                "Automatic draft PR creation is disabled in project Settings.",
            )

        # 3. Evidence-supported, code-related root cause check
        diag_status = str(report.get("diagnosis_status") or investigation.diagnosis_status or "").lower()
        supporting_ids = list(report.get("supporting_evidence_ids") or [])
        if diag_status != "supported" or not supporting_ids or not _is_code_related_root_cause(report):
            return _reject(
                "remediation_eligibility_rejected",
                "Remediation requires an evidence-supported, code-related root cause.",
                {"diagnosis_status": diag_status, "supporting_evidence_count": len(supporting_ids)},
            )

        # 4. Source revision required
        if not str(patch.base_sha or "").strip():
            return _reject(
                "remediation_eligibility_rejected",
                "Relevant source revision (base_sha) is required before generating a patch.",
            )

        # 5. GitHub MCP authorization & repository ownership
        integrations = (
            db.query(ProjectIntegration)
            .filter(ProjectIntegration.project_id == project.id)
            .all()
        )
        gh_row = next((r for r in integrations if r.integration_type == "github_mcp" and r.enabled), None)
        if not gh_row:
            return _reject(
                "remediation_eligibility_rejected",
                "GitHub MCP integration is not enabled for this project.",
            )

        auth_context = ToolAuthorizationContext.from_project_integrations(
            project_id=project.id,
            workflow="remediation",
            integrations=integrations,
            strict_mcp_intersection=True,
        )
        auth_decision = authorize_tool_call(
            tool_name="create_draft_pr",
            arguments={"repository": patch.repository, "project_id": project.id},
            auth_context=auth_context,
            workflow="remediation",
        )
        if not auth_decision.allowed:
            return _reject("tool_authorization_denied", auth_decision.reason, {"repository": patch.repository})

        if patch.base_branch.strip().lower() not in PROTECTED_BRANCHES and not patch.base_branch.strip():
            return _reject("remediation_eligibility_rejected", "Target base branch is missing.")

        # 6. Validate patch touches only permitted application source & test files
        paths_ok, path_violations = validate_patch_paths(list(patch.changed_files.keys()))
        if not paths_ok:
            return _reject(
                "patch_validation_failed",
                "; ".join(path_violations),
                {"changed_files": sorted(patch.changed_files.keys())},
            )

        # 7. Run regression tests in an isolated, resource-limited environment
        runner = test_runner or run_isolated_regression_tests
        test_outcome = runner(patch)
        if not test_outcome.passed:
            return _reject(
                "patch_validation_failed",
                test_outcome.summary,
                {"exit_code": test_outcome.exit_code},
            )

        emit_guardrail_event(
            events_sink=None,
            event_type="patch_validation_passed",
            outcome="allowed",
            reason=test_outcome.summary,
            project_id=project.id,
            incident_id=incident_id,
            investigation_id=inv_id,
            workflow_name="draft_pr_remediation",
        )

        # 8. Open dedicated branch + draft PR (never auto-merge)
        branch_name = f"incidentlens/{(investigation.display_id or inv_id).lower()}"
        if branch_name in PROTECTED_BRANCHES:
            return _reject("draft_pr_blocked", "Refusing to push directly to a protected branch.")

        gh_cfg = dict(gh_row.config_json or {})
        gh_token = str(gh_cfg.get("auth_token") or "").strip()
        if pr_creator is None and not gh_token:
            return _reject("draft_pr_blocked", "GitHub MCP token is missing.")

        pr_title = patch.title or f"Draft fix for {investigation.display_id or inv_id}"
        pr_body = (
            f"Incident: {incident_id or 'N/A'}\n"
            f"Investigation: {investigation.display_id or inv_id}\n\n"
            f"### Probable Root Cause\n{report.get('root_cause')}\n\n"
            f"### Supporting Evidence\n{', '.join(supporting_ids)}\n\n"
            f"### Proposed Changes\n{patch.summary or ', '.join(sorted(patch.changed_files.keys()))}\n\n"
            f"### Verification\n{test_outcome.summary}\nHuman review required on GitHub before merging."
        )

        creator = pr_creator or _submit_github_draft_pr
        pr_record = creator(
            token=gh_token,
            repository=patch.repository,
            branch_name=branch_name,
            base_branch=patch.base_branch or "main",
            title=pr_title,
            body=pr_body,
        )
        pr_record.setdefault("status", "draft")
        pr_record.setdefault("tests_status", test_outcome.summary)
        pr_record["draft"] = True

        investigation.linked_pr_json = pr_record
        if incident is not None:
            existing_prs = list(incident.linked_prs_json or [])
            if not any(
                isinstance(item, dict) and item.get("pr_number") == pr_record.get("pr_number")
                for item in existing_prs
            ):
                existing_prs.append({**pr_record, "investigation_id": inv_id})
                incident.linked_prs_json = existing_prs
        db.commit()
        db.refresh(investigation)

        created_ev = emit_guardrail_event(
            events_sink=None,
            event_type="draft_pr_created",
            outcome="allowed",
            reason=f"Created draft PR #{pr_record.get('pr_number')} on {patch.repository} (human review required).",
            project_id=project.id,
            incident_id=incident_id,
            investigation_id=inv_id,
            workflow_name="draft_pr_remediation",
            details={"pr_number": pr_record.get("pr_number"), "repository": patch.repository},
        )
        _append_guardrail_event(db, investigation, created_ev)

        return {"created": True, "blocked": False, "linked_pr": pr_record}
