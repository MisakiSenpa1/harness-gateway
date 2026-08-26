"""Candidate-only one-shot runner for the sealed final handoff provisioner.

The final deployment composition root owns the already-loaded authority
provider, principal-binding resolver, trusted clock, and short-lived evidence
presenter.  This module never opens a configuration file, accepts a key, or
serializes a presentation.  It turns only the fixed E4 handoff stages into
calls to :mod:`handoff_provision`.

Every presentation crosses the helper boundary through an anonymous POSIX pipe
at ``/proc/self/fd/<n>``.  The producer retains authority material in memory;
the presentation is neither named nor written to disk, and this runner returns
only the provisioner's digest-only result.  It is deliberately unavailable on
non-VPS hosts.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib
import json
import os
import subprocess
import sys
import threading
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterator, Protocol, Sequence
from uuid import NAMESPACE_URL, UUID, uuid5

from harness_gateway.core.contracts import (
    EXPECTED_EMPTY_HEAD_SHA256,
    AuthorityAction,
    AuthorityBinding,
    ProjectAuthorityBinding,
    TaskCapabilityGrant,
    ValidationError,
    task_capability_grant_facts,
)
from harness_gateway.storage import SQLiteStorage

import handoff_provision as provision

RESEARCH_ROOT = Path(__file__).resolve().parent.parent
if str(RESEARCH_ROOT) not in sys.path:
    sys.path.insert(0, str(RESEARCH_ROOT))

import offsite_git_backup


_FACTORY = provision._FACTORY
_MAX_PRESENTATION_BYTES = provision.MAX_PRESENTATION_BYTES


class CandidateRunnerError(RuntimeError):
    """The one-shot candidate runner rejected an incomplete sealed runtime."""


@dataclass(frozen=True, slots=True)
class ProjectCreateIntent:
    """The entire create-grant claim that the deployment-owned presenter sees."""

    candidate_id: str
    plan_sha256: str
    binding: ProjectAuthorityBinding
    create_invocation_id: str
    create_request_sha256: str
    grant_expires_at: str


@dataclass(frozen=True, slots=True)
class AuthorityChangeIntent:
    """The entire fixed authority-change claim that the presenter sees."""

    candidate_id: str
    plan_sha256: str
    task_id: str
    binding: AuthorityBinding
    action: AuthorityAction
    lease_family_id: str
    expected_head_transition_sha256: str
    proposed_grants: tuple[TaskCapabilityGrant, ...]
    proposed_grants_sha256: str
    proposed_grants_count: int
    requested_lease_expires_at: str


class OneShotPresentationProducer(Protocol):
    """Deployment-owned signer/presenter; it exposes no key or configuration."""

    def present_project_task_create_grant(self, intent: ProjectCreateIntent) -> bytes:
        """Return one bounded signed project-task-create presentation."""

    def present_authority_change(self, intent: AuthorityChangeIntent) -> bytes:
        """Return one bounded signed authority-change presentation."""


@dataclass(frozen=True, slots=True)
class CandidateHandoffRuntime:
    """In-memory authority components supplied by the candidate composition root.

    This object intentionally has no config-path, secret, or serialization API.
    Its producer can be an adapter over existing deployment-held authority
    material, but the runner only sees opaque returned presentation bytes.
    """

    authority_provider: object
    trusted_clock: Callable[[], str]
    project_binding: ProjectAuthorityBinding
    binding_for_task: Callable[[str], AuthorityBinding]
    presentation_producer: OneShotPresentationProducer

    def provision_context(self) -> provision.ProvisioningContext:
        return provision._coerce_context(self)


def _require_runtime(value: object) -> CandidateHandoffRuntime:
    runtime = CandidateHandoffRuntime(
        authority_provider=getattr(value, "authority_provider", None),
        trusted_clock=getattr(value, "trusted_clock", None),
        project_binding=getattr(value, "project_binding", None),
        binding_for_task=getattr(value, "binding_for_task", None),
        presentation_producer=getattr(value, "presentation_producer", None),
    )
    # Reuse the provisioner's strict structural checks before validating the
    # presenter interface.  The presenter itself must remain opaque here.
    runtime.provision_context()
    if not callable(
        getattr(runtime.presentation_producer, "present_project_task_create_grant", None)
    ) or not callable(
        getattr(runtime.presentation_producer, "present_authority_change", None)
    ):
        raise CandidateRunnerError("runtime has no one-shot presentation producer")
    return runtime


def load_candidate_handoff_runtime(factory_spec: str) -> CandidateHandoffRuntime:
    """Load one deployment-owned zero-argument runtime factory.

    The factory itself is the only place that may bind already-loaded deployment
    material to this structural object.  This loader never reads environment
    variables or files and never reports factory values.
    """

    if _FACTORY.fullmatch(factory_spec) is None:
        raise CandidateRunnerError("candidate runtime factory spelling is invalid")
    module_name, separator, attribute = factory_spec.partition(":")
    if not separator:
        raise CandidateRunnerError("candidate runtime factory spelling is invalid")
    try:
        factory = getattr(importlib.import_module(module_name), attribute)
    except (ImportError, AttributeError) as exc:
        raise CandidateRunnerError("candidate runtime factory is unavailable") from exc
    if not callable(factory):
        raise CandidateRunnerError("candidate runtime factory is not callable")
    try:
        return _require_runtime(factory())
    except CandidateRunnerError:
        raise
    except Exception as exc:
        raise CandidateRunnerError("candidate runtime factory failed") from exc


def _canonical_family_id(plan: provision.HandoffPlan, task_id: str) -> str:
    """Derive the sole bootstrap family identity; this is not an authority grant."""

    try:
        UUID(task_id)
    except (TypeError, ValueError) as exc:
        raise CandidateRunnerError("handoff task ID is invalid") from exc
    return str(
        uuid5(
            NAMESPACE_URL,
            "harness.gateway.final-handoff.bootstrap-family.v1:"
            + plan.plan_sha256
            + ":"
            + task_id,
        )
    )


def _presentation_bytes(value: object) -> bytes:
    if not isinstance(value, bytes) or not 1 <= len(value) <= _MAX_PRESENTATION_BYTES:
        raise CandidateRunnerError("one-shot presentation has an invalid byte length")
    return value


@contextmanager
def _anonymous_presentation_pipe(value: bytes) -> Iterator[Path]:
    """Expose ``value`` once through an unnamed pipe, never a filesystem path."""

    if os.name != "posix" or not Path("/proc/self/fd").is_dir():
        raise CandidateRunnerError("candidate handoff runner requires the VPS POSIX fd path")
    reader, writer = os.pipe()
    os.set_inheritable(reader, False)
    os.set_inheritable(writer, False)
    failure: list[BaseException] = []

    def write_once() -> None:
        try:
            remaining = memoryview(value)
            while remaining:
                written = os.write(writer, remaining)
                remaining = remaining[written:]
        except BrokenPipeError:
            # The callee failed before opening its one-shot presentation.  The
            # caller receives that original failure; presentation bytes remain
            # unnamed and are discarded with this thread.
            pass
        except BaseException as exc:  # pragma: no cover - OS-level failure
            failure.append(exc)
        finally:
            try:
                os.close(writer)
            except OSError:
                pass

    thread = threading.Thread(target=write_once, name="handoff-presentation", daemon=True)
    thread.start()
    try:
        yield Path(f"/proc/self/fd/{reader}")
        if failure:
            raise CandidateRunnerError("one-shot presentation pipe failed") from failure[0]
    finally:
        try:
            os.close(reader)
        except OSError:
            pass
        thread.join(timeout=2)
        if thread.is_alive():  # pragma: no cover - impossible after reader close
            raise CandidateRunnerError("one-shot presentation pipe did not close")


def _grant_facts(
    grants: tuple[TaskCapabilityGrant, ...]
) -> tuple[str, int]:
    _canonical, _json, digest, count = task_capability_grant_facts(
        grants, require_nonempty=True
    )
    return digest, count


class CandidateHandoffRunner:
    """Run the finite E4 handoff with one in-memory presenter and no retries."""

    def __init__(
        self,
        *,
        plan: provision.HandoffPlan,
        state_path: Path,
        database_path: Path,
        binding_output: Path,
        runtime: CandidateHandoffRuntime,
    ) -> None:
        if not isinstance(plan, provision.HandoffPlan):
            raise CandidateRunnerError("handoff plan is invalid")
        self.plan = plan
        self.state_path = state_path
        self.database_path = database_path
        self.binding_output = binding_output
        self.runtime = _require_runtime(runtime)
        self.provisioner = provision.HandoffProvisioner(
            plan=plan,
            state_path=state_path,
            database_path=database_path,
            context=self.runtime.provision_context(),
        )

    def run(
        self,
        *,
        create_grant_expires_at: str,
        bootstrap_lease_expires_at: str,
        runtime_lease_expires_at: str,
    ) -> dict[str, object]:
        """Execute or safely re-open only the sealed five-stage sequence."""

        self.plan.assert_final_deployment_target()
        self.provisioner.prepare_worktree()
        state = self.provisioner._state()
        if provision._state_phase(state) < provision._PHASE_ORDER["task_created"]:
            request = provision._create_request(self.plan, self.runtime.project_binding)
            create_intent = ProjectCreateIntent(
                candidate_id=self.plan.candidate_id,
                plan_sha256=self.plan.plan_sha256,
                binding=self.runtime.project_binding,
                create_invocation_id=request.local_write_invocation_id,
                create_request_sha256=request.request_sha256,
                grant_expires_at=create_grant_expires_at,
            )
            presentation = _presentation_bytes(
                self.runtime.presentation_producer.present_project_task_create_grant(
                    create_intent
                )
            )
            with _anonymous_presentation_pipe(presentation) as path:
                self.provisioner.create_task(path)
            state = self.provisioner._state()

        task_id = self.provisioner._state_task_id(state)
        binding = provision._task_context_matches(
            self.plan, self.runtime.provision_context(), task_id
        )
        runtime_grants = provision._runtime_grants(task_id, self.plan)
        bootstrap_grants = provision._bootstrap_grants(runtime_grants, task_id)
        family_id = _canonical_family_id(self.plan, task_id)

        if provision._state_phase(state) < provision._PHASE_ORDER["bootstrap_issued"]:
            grants_sha256, grants_count = _grant_facts(bootstrap_grants)
            bootstrap_intent = AuthorityChangeIntent(
                candidate_id=self.plan.candidate_id,
                plan_sha256=self.plan.plan_sha256,
                task_id=task_id,
                binding=binding,
                action=AuthorityAction.ISSUE,
                lease_family_id=family_id,
                expected_head_transition_sha256=EXPECTED_EMPTY_HEAD_SHA256,
                proposed_grants=bootstrap_grants,
                proposed_grants_sha256=grants_sha256,
                proposed_grants_count=grants_count,
                requested_lease_expires_at=bootstrap_lease_expires_at,
            )
            presentation = _presentation_bytes(
                self.runtime.presentation_producer.present_authority_change(
                    bootstrap_intent
                )
            )
            with _anonymous_presentation_pipe(presentation) as path:
                self.provisioner.issue_bootstrap_lease(path, bootstrap_lease_expires_at)
            state = self.provisioner._state()

        if provision._state_phase(state) < provision._PHASE_ORDER["task_active"]:
            self.provisioner.activate_task()
            state = self.provisioner._state()

        if provision._state_phase(state) < provision._PHASE_ORDER["runtime_restricted"]:
            with SQLiteStorage(self.database_path) as storage:
                current = storage.read_current_task_authority(binding)
            if current is None:
                raise CandidateRunnerError("bootstrap authority head is unavailable")
            lease, head = current
            if lease.lease_family_id != family_id:
                raise CandidateRunnerError("bootstrap authority family differs")
            grants_sha256, grants_count = _grant_facts(runtime_grants)
            restrict_intent = AuthorityChangeIntent(
                candidate_id=self.plan.candidate_id,
                plan_sha256=self.plan.plan_sha256,
                task_id=task_id,
                binding=binding,
                action=AuthorityAction.RESTRICT,
                lease_family_id=family_id,
                expected_head_transition_sha256=head.head_transition_sha256,
                proposed_grants=runtime_grants,
                proposed_grants_sha256=grants_sha256,
                proposed_grants_count=grants_count,
                requested_lease_expires_at=runtime_lease_expires_at,
            )
            presentation = _presentation_bytes(
                self.runtime.presentation_producer.present_authority_change(
                    restrict_intent
                )
            )
            with _anonymous_presentation_pipe(presentation) as path:
                self.provisioner.restrict_to_runtime(
                    path, runtime_lease_expires_at, self.binding_output
                )
        else:
            # A crash after the durable restriction but before the no-overwrite
            # binding write must be recoverable without asking the presenter to
            # manufacture a second authority observation.
            self.provisioner.restrict_to_runtime(
                self.binding_output, runtime_lease_expires_at, self.binding_output
            )

        result = self.provisioner.verify(self.binding_output)
        return dict(result)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="candidate_handoff_runner.py")
    parser.add_argument("--plan", required=True, type=Path)
    parser.add_argument("--state", required=True, type=Path)
    parser.add_argument("--database", required=True, type=Path)
    parser.add_argument("--binding-output", required=True, type=Path)
    parser.add_argument("--runtime-context", required=True)
    parser.add_argument("--offsite-remote", required=True)
    parser.add_argument("--create-grant-expires-at", required=True)
    parser.add_argument("--bootstrap-lease-expires-at", required=True)
    parser.add_argument("--runtime-lease-expires-at", required=True)
    return parser


def _verify_offsite_backup(plan: provision.HandoffPlan, remote: str) -> None:
    try:
        offsite_git_backup.backup_repository(
            repo=Path(plan.source_bare_repository),
            remote=remote,
            required_ref=plan.expected_push_ref,
            expected_commit=plan.worktree_commit,
        )
    except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
        raise CandidateRunnerError("offsite Git backup verification failed") from exc


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        plan = provision.HandoffPlan.load(args.plan)
        _verify_offsite_backup(plan, args.offsite_remote)
        runtime = load_candidate_handoff_runtime(args.runtime_context)
        result = CandidateHandoffRunner(
            plan=plan,
            state_path=args.state,
            database_path=args.database,
            binding_output=args.binding_output,
            runtime=runtime,
        ).run(
            create_grant_expires_at=args.create_grant_expires_at,
            bootstrap_lease_expires_at=args.bootstrap_lease_expires_at,
            runtime_lease_expires_at=args.runtime_lease_expires_at,
        )
    except (CandidateRunnerError, provision.ProvisionError, ValidationError):
        print("CANDIDATE_HANDOFF_RESULT=failed", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
