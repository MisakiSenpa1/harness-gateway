from __future__ import annotations

import hashlib
import hmac
import json
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import uuid4

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import handoff_provision as provision
from harness_gateway.authority import AuthorityEvaluation, AuthorityService, OfflineTrustedAuthorityProvider
from harness_gateway.core.contracts import (
    EXPECTED_EMPTY_HEAD_SHA256,
    AuthorityAction,
    AuthorityBinding,
    ProjectAuthorityBinding,
    TaskCapability,
    authority_evidence_id_sha256,
    compute_project_task_create_grant_evidence_id_sha256,
    task_capability_grant_facts,
    workspace_root_resource_sha256,
)
from harness_gateway.ingress.contracts import IngressIdentity
from harness_gateway.ingress.service import (
    GatewayProjectBinding,
    IngressPrincipalBindingHasher,
    IngressPrincipalBindingProvider,
)
from harness_gateway.storage import SQLiteStorage


KEY = b"handoff-provisioner-test-key".ljust(32, b"!")
PROVIDER_ID = "offline-provider"
PROVIDER_KEY_ID = "offline-key-1"
T0 = "2026-08-22T00:00:00.000000Z"
T1 = "2026-08-22T00:00:01.000000Z"
T2 = "2026-08-22T00:00:02.000000Z"
T3 = "2026-08-22T00:00:03.000000Z"


def _canonical(value: object) -> bytes:
    return json.dumps(
        value, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")


def _plus(value: str, seconds: int) -> str:
    return (
        datetime.fromisoformat(value[:-1] + "+00:00") + timedelta(seconds=seconds)
    ).astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _binding_value(binding: ProjectAuthorityBinding) -> dict[str, str]:
    return {
        "project_id": binding.project_id,
        "stable_principal_binding_id": binding.stable_principal_binding_id,
        "principal_binding_hmac_key_id": binding.principal_binding_hmac_key_id,
        "principal_binding_hmac_sha256": binding.principal_binding_hmac_sha256,
        "execution_target_id": binding.execution_target_id,
        "workspace_root_sha256": binding.workspace_root_sha256,
    }


def _task_binding_value(binding: AuthorityBinding) -> dict[str, str]:
    return {
        "project_id": binding.project_id,
        "operation_task_id": binding.operation_task_id,
        "stable_principal_binding_id": binding.stable_principal_binding_id,
        "principal_binding_hmac_key_id": binding.principal_binding_hmac_key_id,
        "principal_binding_hmac_sha256": binding.principal_binding_hmac_sha256,
        "execution_target_id": binding.execution_target_id,
        "workspace_root_sha256": binding.workspace_root_sha256,
    }


def _signed_project_create(
    binding: ProjectAuthorityBinding, request_sha256: str, invocation_id: str, now: str
) -> bytes:
    nonce = b"c" * 32
    values = {
        "provider_id": PROVIDER_ID,
        "provider_key_id": PROVIDER_KEY_ID,
        "binding": binding,
        "create_invocation_id": invocation_id,
        "create_request_sha256": request_sha256,
        "grant_expires_at": _plus(now, 300),
        "evidence_issued_at": now,
        "evidence_expires_at": _plus(now, 120),
        "nonce_sha256": hashlib.sha256(nonce).hexdigest(),
    }
    evidence = {
        "binding": _binding_value(binding),
        "create_invocation_id": invocation_id,
        "create_request_sha256": request_sha256,
        "grant_expires_at": values["grant_expires_at"],
        "evidence_issued_at": now,
        "evidence_expires_at": values["evidence_expires_at"],
        "evidence_id_sha256": compute_project_task_create_grant_evidence_id_sha256(
            **values
        ),
        "nonce_hex": nonce.hex(),
    }
    preimage = {
        "schema_version": 1,
        "digest_domain": "harness.gateway.authority.offline-project-task-create-grant-signature.v1",
        "provider_id": PROVIDER_ID,
        "provider_key_id": PROVIDER_KEY_ID,
        "signature_algorithm": "hmac-sha256",
        "evidence": evidence,
    }
    return _canonical(
        {
            "schema_version": 1,
            "digest_domain": "harness.gateway.authority.offline-project-task-create-grant.v1",
            "provider_id": PROVIDER_ID,
            "provider_key_id": PROVIDER_KEY_ID,
            "signature_algorithm": "hmac-sha256",
            "evidence": evidence,
            "signature_sha256": hmac.new(KEY, _canonical(preimage), hashlib.sha256).hexdigest(),
        }
    )


def _signed_authority_change(
    binding: AuthorityBinding,
    *,
    action: AuthorityAction,
    family_id: str,
    expected_head_transition_sha256: str,
    grants: tuple[object, ...],
    now: str,
    nonce_byte: bytes,
) -> bytes:
    canonical_grants, _, grants_sha256, grants_count = task_capability_grant_facts(grants)
    nonce = nonce_byte * 32
    evidence_id = authority_evidence_id_sha256(
        provider_id=PROVIDER_ID,
        provider_key_id=PROVIDER_KEY_ID,
        action=action,
        lease_family_id=family_id,
        expected_head_transition_sha256=expected_head_transition_sha256,
        project_id=binding.project_id,
        operation_task_id=binding.operation_task_id,
        stable_principal_binding_id=binding.stable_principal_binding_id,
        principal_binding_hmac_key_id=binding.principal_binding_hmac_key_id,
        principal_binding_hmac_sha256=binding.principal_binding_hmac_sha256,
        execution_target_id=binding.execution_target_id,
        workspace_root_sha256=binding.workspace_root_sha256,
        proposed_grants_sha256=grants_sha256,
        proposed_grants_count=grants_count,
        evidence_issued_at=now,
        evidence_expires_at=_plus(now, 120),
        nonce_sha256=hashlib.sha256(nonce).hexdigest(),
    )
    receipt = {
        "receipt_id": str(uuid4()),
        "action": action.value,
        "lease_family_id": family_id,
        "expected_head_transition_sha256": expected_head_transition_sha256,
        "binding": _task_binding_value(binding),
        "proposed_grants": [grant.canonical_value for grant in canonical_grants],
        "evidence_issued_at": now,
        "evidence_expires_at": _plus(now, 120),
        "evidence_id_sha256": evidence_id,
        "nonce_hex": nonce.hex(),
        "external_reference": None,
    }
    preimage = {
        "schema_version": 1,
        "digest_domain": "harness.gateway.authority.offline-presentation-signature.v1",
        "provider_id": PROVIDER_ID,
        "provider_key_id": PROVIDER_KEY_ID,
        "signature_algorithm": "hmac-sha256",
        "receipt": receipt,
    }
    return _canonical(
        {
            "schema_version": 1,
            "digest_domain": "harness.gateway.authority.offline-presentation.v1",
            "provider_id": PROVIDER_ID,
            "provider_key_id": PROVIDER_KEY_ID,
            "signature_algorithm": "hmac-sha256",
            "receipt": receipt,
            "signature_sha256": hmac.new(KEY, _canonical(preimage), hashlib.sha256).hexdigest(),
        }
    )


class _Clock:
    def __init__(self, value: str) -> None:
        self.value = value

    def __call__(self) -> str:
        return self.value


class _Context:
    def __init__(self, project: ProjectAuthorityBinding, clock: _Clock) -> None:
        self.authority_provider = OfflineTrustedAuthorityProvider(
            PROVIDER_ID, {PROVIDER_KEY_ID: KEY}
        )
        self.trusted_clock = clock
        self.project_binding = project

    def binding_for_task(self, task_id: str) -> AuthorityBinding:
        return AuthorityBinding(
            project_id=self.project_binding.project_id,
            operation_task_id=task_id,
            stable_principal_binding_id=self.project_binding.stable_principal_binding_id,
            principal_binding_hmac_key_id=self.project_binding.principal_binding_hmac_key_id,
            principal_binding_hmac_sha256=self.project_binding.principal_binding_hmac_sha256,
            execution_target_id=self.project_binding.execution_target_id,
            workspace_root_sha256=self.project_binding.workspace_root_sha256,
        )


class HandoffProvisionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.source = self.root / "source"
        self.bare = self.root / "repository.git"
        self.workspace = self.root / "handoff-worktree"
        self._git("init", str(self.source))
        self._git("-C", str(self.source), "config", "user.email", "test@example.invalid")
        self._git("-C", str(self.source), "config", "user.name", "Handoff Test")
        (self.source / "README.md").write_text("fixture\n", encoding="utf-8")
        self._git("-C", str(self.source), "add", "README.md")
        self._git("-C", str(self.source), "commit", "-m", "fixture")
        self.commit = self._git("-C", str(self.source), "rev-parse", "HEAD")
        self._git("init", "--bare", str(self.bare))
        self._git("-C", str(self.source), "remote", "add", "origin", str(self.bare))
        self._git("-C", str(self.source), "push", "origin", f"{self.commit}:refs/heads/bootstrap/codex")
        self._git("--git-dir", str(self.bare), "remote", "add", "origin", str(self.source))
        self.plan_path = self.root / "plan.json"
        payload = {
            "schema_version": 1,
            "candidate_id": f"candidate-final-{self.commit[:7]}",
            "gateway_source_commit": self.commit,
            "backend_source_commit": "b" * 40,
            "backend_endpoint": provision.FIXED_BACKEND_ENDPOINT,
            "backend_mode": provision.FIXED_BACKEND_MODE,
            "backend_workspace_path": ".",
            "backend_workspace_root": str(self.workspace),
            "catalog_lock_sha256": "c" * 64,
            "catalog_sha256": "d" * 64,
            "policy_sha256": "e" * 64,
            "execution_target_id": provision.FIXED_EXECUTION_TARGET_ID,
            "gateway_project_id": provision.FIXED_PROJECT_ID,
            "workspace_root_id": "chatgpt-self-iteration",
            "workspace_root": str(self.workspace),
            "worktree_branch": provision.FIXED_BRANCH,
            "worktree_commit": self.commit,
            "source_bare_repository": str(self.bare),
            "remote_name": "origin",
            "expected_push_ref": f"refs/heads/{provision.FIXED_BRANCH}",
            "server_name": provision.FIXED_SERVER_NAME,
            "server_version": provision.FIXED_SERVER_VERSION,
            "protocol_version": provision.FIXED_PROTOCOL_VERSION,
            "public_tool_count": provision.FIXED_PUBLIC_TOOL_COUNT,
        }
        self.plan_path.write_bytes(provision._canonical_json(payload))
        self.plan = provision.HandoffPlan.load(self.plan_path)
        self.clock = _Clock(T0)
        self.context = _Context(
            ProjectAuthorityBinding(
                project_id=self.plan.gateway_project_id,
                stable_principal_binding_id="chatgpt-web-principal",
                principal_binding_hmac_key_id="ingress-key-1",
                principal_binding_hmac_sha256="a" * 64,
                execution_target_id=self.plan.execution_target_id,
                workspace_root_sha256=workspace_root_resource_sha256(
                    self.plan.workspace_root
                ),
            ),
            self.clock,
        )
        self.state = self.root / "handoff-state.json"
        self.database = self.root / "gateway.sqlite3"
        self.provisioner = provision.HandoffProvisioner(
            plan=self.plan,
            state_path=self.state,
            database_path=self.database,
            context=provision._coerce_context(self.context),
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    @staticmethod
    def _git(*arguments: str) -> str:
        completed = subprocess.run(
            ("git", *arguments),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
            timeout=30,
        )
        if completed.returncode != 0:
            raise AssertionError(completed.stderr.decode("utf-8", errors="replace"))
        return completed.stdout.decode("utf-8", errors="strict").strip()

    def _presentation_file(self, name: str, contents: bytes) -> Path:
        path = self.root / name
        path.write_bytes(contents)
        return path

    def test_full_e4_handoff_sequence_uses_one_create_grant_then_restricts(self) -> None:
        prepared = self.provisioner.prepare_worktree()
        self.assertEqual("worktree_prepared", prepared["phase"])
        self.assertEqual(self.commit, self._git("-C", str(self.workspace), "rev-parse", "HEAD"))
        self.assertTrue((self.workspace / ".git").is_dir())
        bare_branch = subprocess.run(
            [
                "git",
                "--git-dir",
                str(self.bare),
                "show-ref",
                "--verify",
                "--quiet",
                self.plan.expected_push_ref,
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
            timeout=30,
        )
        self.assertEqual(1, bare_branch.returncode)
        request = provision._create_request(self.plan, self.context.project_binding)
        create = self._presentation_file(
            "create.presentation",
            _signed_project_create(
                self.context.project_binding,
                request.request_sha256,
                request.local_write_invocation_id,
                T0,
            ),
        )
        created = self.provisioner.create_task(create)
        task_id = str(created["task_id"])
        self.assertEqual(0, created["task_version"])
        task_binding = self.context.binding_for_task(task_id)
        runtime = provision._runtime_grants(task_id, self.plan)
        bootstrap = provision._bootstrap_grants(runtime, task_id)
        self.assertEqual(8, len(runtime))
        self.assertEqual(9, len(bootstrap))

        self.clock.value = T1
        bootstrap_presentation = self._presentation_file(
            "bootstrap.presentation",
            _signed_authority_change(
                task_binding,
                action=AuthorityAction.ISSUE,
                family_id=str(uuid4()),
                expected_head_transition_sha256=EXPECTED_EMPTY_HEAD_SHA256,
                grants=bootstrap,
                now=T1,
                nonce_byte=b"b",
            ),
        )
        bootstrapped = self.provisioner.issue_bootstrap_lease(
            bootstrap_presentation, _plus(T1, 1800)
        )
        self.assertEqual("bootstrap_issued", bootstrapped["phase"])
        self.clock.value = T2
        active = self.provisioner.activate_task()
        self.assertEqual("task_active", active["phase"])
        self.assertEqual(1, active["task_version"])
        with SQLiteStorage(self.database) as storage:
            current = storage.read_current_task_authority(task_binding)
        self.assertIsNotNone(current)
        assert current is not None
        self.clock.value = T3
        restrict_presentation = self._presentation_file(
            "restrict.presentation",
            _signed_authority_change(
                task_binding,
                action=AuthorityAction.RESTRICT,
                family_id=current[0].lease_family_id,
                expected_head_transition_sha256=current[1].head_transition_sha256,
                grants=runtime,
                now=T3,
                nonce_byte=b"r",
            ),
        )
        restricted = self.provisioner.restrict_to_runtime(
            restrict_presentation, _plus(T3, 1500), None
        )
        self.assertEqual("runtime_restricted", restricted["phase"])
        self.assertEqual(8, json.loads(self.state.read_text(encoding="utf-8"))["runtime_grants_count"])
        with SQLiteStorage(self.database) as storage:
            task = storage.get_task(task_id)
            authority = AuthorityService(
                storage,
                clock=self.clock,
                authority_provider=self.context.authority_provider,
                project_id=self.plan.gateway_project_id,
                principal_binding_resolver=self.context.binding_for_task,
            )
            evaluation = authority.evaluate_current_grants(
                operation_task_id=task_id, required_grants=runtime
            )
        self.assertEqual(1, task.version)
        self.assertEqual("active", task.status.value)
        self.assertIsInstance(evaluation, AuthorityEvaluation)
        self.assertNotIn(TaskCapability.TASK_WRITE, {grant.capability for grant in evaluation.effective_grants})
        # Re-entry never reads a replacement presentation or creates a second task.
        self.assertEqual(restricted, self.provisioner.restrict_to_runtime(self.root / "absent", _plus(T3, 1500), None))

    def test_prepare_worktree_accepts_exact_prepublished_task_ref(self) -> None:
        self._git(
            "--git-dir",
            str(self.bare),
            "update-ref",
            self.plan.expected_push_ref,
            self.commit,
        )
        prepared = self.provisioner.prepare_worktree()
        self.assertEqual("worktree_prepared", prepared["phase"])
        self.assertEqual(
            self.commit,
            self._git("-C", str(self.workspace), "rev-parse", "HEAD"),
        )
        self.assertEqual(
            self.commit,
            self._git(
                "--git-dir",
                str(self.bare),
                "rev-parse",
                self.plan.expected_push_ref,
            ),
        )

    def test_prepare_worktree_rejects_different_prepublished_task_ref(self) -> None:
        (self.source / "README.md").write_text("different\n", encoding="utf-8")
        self._git("-C", str(self.source), "add", "README.md")
        self._git("-C", str(self.source), "commit", "-m", "different")
        different = self._git("-C", str(self.source), "rev-parse", "HEAD")
        self._git(
            "-C",
            str(self.source),
            "push",
            "origin",
            f"{different}:{self.plan.expected_push_ref}",
        )
        with self.assertRaisesRegex(
            provision.ProvisionError, "published handoff branch differs"
        ):
            self.provisioner.prepare_worktree()

    def test_plan_rejects_an_unsealed_backend_or_branch(self) -> None:
        value = json.loads(self.plan_path.read_text(encoding="utf-8"))
        value["backend_workspace_path"] = "nested"
        self.plan_path.write_bytes(provision._canonical_json(value))
        with self.assertRaises(provision.ProvisionError):
            provision.HandoffPlan.load(self.plan_path)
        value["backend_workspace_path"] = "."
        value["worktree_branch"] = "task/other"
        value["expected_push_ref"] = "refs/heads/task/other"
        self.plan_path.write_bytes(provision._canonical_json(value))
        with self.assertRaises(provision.ProvisionError):
            provision.HandoffPlan.load(self.plan_path)

    def test_task_context_accepts_domain_separated_ingress_hmac(self) -> None:
        """Project-create and task authority bindings intentionally differ."""

        identity = IngressIdentity(
            issuer="https://issuer.example",
            audience="https://gateway.example/mcp",
            client_id="chatgpt-client",
            project_id=self.plan.gateway_project_id,
            subject="subject-a",
        )
        project = GatewayProjectBinding(
            project_id=self.plan.gateway_project_id,
            workspace_root_id=self.plan.workspace_root_id,
            workspace_root=self.plan.workspace_root,
            execution_target_id=self.plan.execution_target_id,
        )
        bindings = IngressPrincipalBindingProvider(
            identity,
            project,
            IngressPrincipalBindingHasher(
                identity,
                active_key_id="ingress-key-1",
                keys={"ingress-key-1": b"i" * 32},
            ),
        )
        context = provision.ProvisioningContext(
            authority_provider=self.context.authority_provider,
            trusted_clock=self.clock,
            project_binding=bindings.project_binding(),
            binding_for_task=bindings.binding_for,
        )
        task_id = str(uuid4())
        task_binding = bindings.binding_for(task_id)

        self.assertNotEqual(
            context.project_binding.principal_binding_hmac_sha256,
            task_binding.principal_binding_hmac_sha256,
        )
        self.assertEqual(
            task_binding,
            provision._task_context_matches(self.plan, context, task_id),
        )


if __name__ == "__main__":
    unittest.main()
