from __future__ import annotations

import hashlib
import os
import sys
import unittest
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest import mock
from uuid import UUID, uuid4

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import candidate_handoff_runner as runner
import handoff_provision as provision
from harness_gateway.core.contracts import (
    AuthorityAction,
    AuthorityBinding,
    ProjectAuthorityBinding,
    workspace_root_resource_sha256,
)


_COMMIT = "a" * 40
_TASK_ID = str(uuid4())


class _Provider:
    def present(self, value: bytes) -> object:
        del value
        return object()


class _Producer:
    def __init__(self) -> None:
        self.create: list[runner.ProjectCreateIntent] = []
        self.change: list[runner.AuthorityChangeIntent] = []

    def present_project_task_create_grant(
        self, intent: runner.ProjectCreateIntent
    ) -> bytes:
        self.create.append(intent)
        return b"create-presentation-only"

    def present_authority_change(
        self, intent: runner.AuthorityChangeIntent
    ) -> bytes:
        self.change.append(intent)
        return (
            b"bootstrap-presentation-only"
            if intent.action is AuthorityAction.ISSUE
            else b"restrict-presentation-only"
        )


class _Runtime:
    def __init__(self, plan: provision.HandoffPlan, producer: _Producer) -> None:
        self.authority_provider = _Provider()
        self.trusted_clock = lambda: "2026-08-22T00:00:00.000000Z"
        self.project_binding = ProjectAuthorityBinding(
            project_id=plan.gateway_project_id,
            stable_principal_binding_id="candidate-principal",
            principal_binding_hmac_key_id="candidate-key-1",
            principal_binding_hmac_sha256="b" * 64,
            execution_target_id=plan.execution_target_id,
            workspace_root_sha256=workspace_root_resource_sha256(plan.workspace_root),
        )
        self.presentation_producer = producer

    def binding_for_task(self, task_id: str) -> AuthorityBinding:
        return AuthorityBinding(
            project_id=self.project_binding.project_id,
            operation_task_id=task_id,
            stable_principal_binding_id=(
                self.project_binding.stable_principal_binding_id
            ),
            principal_binding_hmac_key_id=(
                self.project_binding.principal_binding_hmac_key_id
            ),
            principal_binding_hmac_sha256=(
                self.project_binding.principal_binding_hmac_sha256
            ),
            execution_target_id=self.project_binding.execution_target_id,
            workspace_root_sha256=self.project_binding.workspace_root_sha256,
        )


def _plan() -> provision.HandoffPlan:
    workspace = "/srv/chatgpt-mcp-workspace/harness-gateway-infra/worktrees/chatgpt-self-iteration-aaaaaaa"
    return provision.HandoffPlan(
        candidate_id="candidate-final-aaaaaaa",
        gateway_source_commit=_COMMIT,
        backend_source_commit="b" * 40,
        backend_endpoint=provision.FIXED_BACKEND_ENDPOINT,
        backend_mode=provision.FIXED_BACKEND_MODE,
        backend_workspace_path=".",
        backend_workspace_root=workspace,
        catalog_lock_sha256="c" * 64,
        catalog_sha256="d" * 64,
        policy_sha256="e" * 64,
        execution_target_id=provision.FIXED_EXECUTION_TARGET_ID,
        gateway_project_id=provision.FIXED_PROJECT_ID,
        workspace_root_id="chatgpt-self-iteration",
        workspace_root=workspace,
        worktree_branch=provision.FIXED_BRANCH,
        worktree_commit=_COMMIT,
        source_bare_repository=provision.FIXED_BARE_REPOSITORY,
        remote_name=provision.FIXED_REMOTE_NAME,
        expected_push_ref=f"refs/heads/{provision.FIXED_BRANCH}",
        server_name=provision.FIXED_SERVER_NAME,
        server_version=provision.FIXED_SERVER_VERSION,
        protocol_version=provision.FIXED_PROTOCOL_VERSION,
        public_tool_count=provision.FIXED_PUBLIC_TOOL_COUNT,
        plan_sha256=hashlib.sha256(b"sealed-runner-plan").hexdigest(),
    )


class CandidateHandoffRunnerTests(unittest.TestCase):
    def test_main_requires_offsite_backup_before_handoff(self) -> None:
        plan = _plan()
        events: list[str] = []

        class FakeRunner:
            def __init__(self, **kwargs: object) -> None:
                del kwargs
                events.append("runner-created")

            def run(self, **kwargs: str) -> dict[str, object]:
                del kwargs
                events.append("handoff")
                return {"phase": "runtime_restricted"}

        def fake_backup(**kwargs: object) -> object:
            self.assertEqual(Path(plan.source_bare_repository), kwargs["repo"])
            self.assertEqual("github", kwargs["remote"])
            self.assertEqual(plan.expected_push_ref, kwargs["required_ref"])
            self.assertEqual(plan.worktree_commit, kwargs["expected_commit"])
            events.append("backup")
            return object()

        arguments = [
            "--plan", "/sealed/plan.json",
            "--state", "/sealed/state.json",
            "--database", "/sealed/gateway.sqlite3",
            "--binding-output", "/sealed/binding.json",
            "--runtime-context", "deployment:factory",
            "--offsite-remote", "github",
            "--create-grant-expires-at", "2026-08-22T00:05:00.000000Z",
            "--bootstrap-lease-expires-at", "2026-08-22T00:30:00.000000Z",
            "--runtime-lease-expires-at", "2026-08-22T00:25:00.000000Z",
        ]
        with (
            mock.patch.object(provision.HandoffPlan, "load", return_value=plan),
            mock.patch.object(runner, "load_candidate_handoff_runtime", return_value=object()),
            mock.patch.object(runner, "CandidateHandoffRunner", FakeRunner),
            mock.patch.object(runner.offsite_git_backup, "backup_repository", side_effect=fake_backup),
        ):
            self.assertEqual(0, runner.main(arguments))

        self.assertEqual(["backup", "runner-created", "handoff"], events)

    def test_main_stops_before_handoff_when_offsite_backup_fails(self) -> None:
        plan = _plan()
        arguments = [
            "--plan", "/sealed/plan.json",
            "--state", "/sealed/state.json",
            "--database", "/sealed/gateway.sqlite3",
            "--binding-output", "/sealed/binding.json",
            "--runtime-context", "deployment:factory",
            "--offsite-remote", "github",
            "--create-grant-expires-at", "2026-08-22T00:05:00.000000Z",
            "--bootstrap-lease-expires-at", "2026-08-22T00:30:00.000000Z",
            "--runtime-lease-expires-at", "2026-08-22T00:25:00.000000Z",
        ]
        with (
            mock.patch.object(provision.HandoffPlan, "load", return_value=plan),
            mock.patch.object(
                runner.offsite_git_backup,
                "backup_repository",
                side_effect=RuntimeError("offsite unavailable"),
            ),
            mock.patch.object(runner, "CandidateHandoffRunner") as candidate_runner,
        ):
            self.assertEqual(1, runner.main(arguments))

        candidate_runner.assert_not_called()

    def test_anonymous_pipe_is_vps_only_and_never_names_a_file(self) -> None:
        if os.name != "posix":
            with self.assertRaises(runner.CandidateRunnerError):
                with runner._anonymous_presentation_pipe(b"opaque"):
                    pass
            return
        with runner._anonymous_presentation_pipe(b"opaque") as path:
            self.assertTrue(str(path).startswith("/proc/self/fd/"))
            self.assertEqual(b"opaque", path.read_bytes())

    def test_runner_constructs_exact_create_bootstrap_restrict_intents(self) -> None:
        plan = _plan()
        producer = _Producer()
        runtime = _Runtime(plan, producer)
        captured: list[bytes] = []

        class FakeProvisioner:
            def __init__(self, **kwargs: object) -> None:
                del kwargs
                self.state: dict[str, object] = {"phase": "worktree_prepared"}

            def prepare_worktree(self) -> dict[str, object]:
                return dict(self.state)

            def _state(self) -> dict[str, object]:
                return dict(self.state)

            @staticmethod
            def _state_task_id(state: dict[str, object]) -> str:
                return str(state["task_id"])

            def create_task(self, path: Path) -> dict[str, object]:
                self.assert_path(path)
                self.state.update(phase="task_created", task_id=_TASK_ID)
                return dict(self.state)

            def issue_bootstrap_lease(self, path: Path, expires_at: str) -> dict[str, object]:
                self.assert_path(path)
                self.assertEqual("2026-08-22T00:30:00.000000Z", expires_at)
                self.state["phase"] = "bootstrap_issued"
                return dict(self.state)

            def activate_task(self) -> dict[str, object]:
                self.state["phase"] = "task_active"
                return dict(self.state)

            def restrict_to_runtime(
                self, path: Path, expires_at: str, binding_output: Path
            ) -> dict[str, object]:
                self.assert_path(path)
                self.assertEqual("2026-08-22T00:25:00.000000Z", expires_at)
                self.assertEqual(Path("/sealed/binding.json"), binding_output)
                self.state["phase"] = "runtime_restricted"
                return dict(self.state)

            def verify(self, binding_output: Path) -> dict[str, object]:
                self.assertEqual(Path("/sealed/binding.json"), binding_output)
                return {"phase": "runtime_restricted", "binding_sha256": "f" * 64}

            @staticmethod
            def assert_path(path: Path) -> None:
                # The transport abstraction is patched below; the runner still
                # passes only a path-like opaque handle to the provisioner.
                if path != Path("/opaque/fd"):
                    raise AssertionError("unexpected presentation handle")

            @staticmethod
            def assertEqual(left: object, right: object) -> None:
                if left != right:
                    raise AssertionError(f"values differ: {left!r} != {right!r}")

        @contextmanager
        def fake_pipe(value: bytes):
            captured.append(value)
            yield Path("/opaque/fd")

        family_id = runner._canonical_family_id(plan, _TASK_ID)
        current = (
            SimpleNamespace(lease_family_id=family_id),
            SimpleNamespace(head_transition_sha256="9" * 64),
        )

        class FakeStorage:
            def __init__(self, path: Path) -> None:
                self.path = path

            def __enter__(self) -> "FakeStorage":
                return self

            def __exit__(self, *args: object) -> None:
                return None

            @staticmethod
            def read_current_task_authority(binding: AuthorityBinding) -> object:
                del binding
                return current

        with (
            mock.patch.object(provision.HandoffPlan, "assert_final_deployment_target"),
            mock.patch.object(provision, "HandoffProvisioner", FakeProvisioner),
            mock.patch.object(runner, "_anonymous_presentation_pipe", fake_pipe),
            mock.patch.object(runner, "SQLiteStorage", FakeStorage),
        ):
            result = runner.CandidateHandoffRunner(
                plan=plan,
                state_path=Path("/sealed/state.json"),
                database_path=Path("/sealed/gateway.sqlite3"),
                binding_output=Path("/sealed/binding.json"),
                runtime=runtime,
            ).run(
                create_grant_expires_at="2026-08-22T00:05:00.000000Z",
                bootstrap_lease_expires_at="2026-08-22T00:30:00.000000Z",
                runtime_lease_expires_at="2026-08-22T00:25:00.000000Z",
            )

        self.assertEqual({"phase": "runtime_restricted", "binding_sha256": "f" * 64}, result)
        self.assertEqual(
            [
                b"create-presentation-only",
                b"bootstrap-presentation-only",
                b"restrict-presentation-only",
            ],
            captured,
        )
        self.assertEqual(1, len(producer.create))
        self.assertEqual(2, len(producer.change))
        self.assertEqual("2026-08-22T00:05:00.000000Z", producer.create[0].grant_expires_at)
        self.assertEqual(AuthorityAction.ISSUE, producer.change[0].action)
        self.assertEqual(9, producer.change[0].proposed_grants_count)
        self.assertEqual(runner.EXPECTED_EMPTY_HEAD_SHA256, producer.change[0].expected_head_transition_sha256)
        self.assertEqual(AuthorityAction.RESTRICT, producer.change[1].action)
        self.assertEqual(8, producer.change[1].proposed_grants_count)
        self.assertEqual("9" * 64, producer.change[1].expected_head_transition_sha256)
        self.assertNotIn(b"presentation", str(result).encode("utf-8"))

    def test_runtime_requires_a_real_one_shot_presenter(self) -> None:
        plan = _plan()
        missing = SimpleNamespace(
            authority_provider=_Provider(),
            trusted_clock=lambda: "2026-08-22T00:00:00.000000Z",
            project_binding=_Runtime(plan, _Producer()).project_binding,
            binding_for_task=lambda task_id: _Runtime(plan, _Producer()).binding_for_task(task_id),
        )
        with self.assertRaises(runner.CandidateRunnerError):
            runner._require_runtime(missing)

        self.assertIsInstance(UUID(runner._canonical_family_id(plan, _TASK_ID)), UUID)


if __name__ == "__main__":
    unittest.main()
