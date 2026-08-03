from __future__ import annotations

import dataclasses
import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from harness_gateway.core.contracts import (
    MAX_SKILL_REGISTRY_ENTRIES,
    SKILL_METADATA_SCHEMA_VERSION,
    SkillDescriptor,
    SkillFailureCode,
    SkillListRequest,
    SkillListResult,
    SkillOperationContext,
    SkillPermission,
    SkillRegistryBuild,
    SkillRegistryEntry,
    SkillRegistryError,
    SkillRegistryRefreshRequest,
    SkillScope,
    SkillSnapshotLookupRequest,
    SkillSnapshotReference,
    SkillSourceObservation,
    SkillVersionLookupRequest,
    ValidationError,
    canonicalize_skill_metadata,
    canonicalize_skill_source,
    skill_registry_build_id,
    skill_registry_entry_sort_key,
    skill_semver_sort_key,
    skill_snapshot_id,
    skill_source_binding_id,
    skill_source_content_sha256,
    skill_source_observation_id,
    validate_skill_absolute_path,
    validate_skill_source_relative_path,
    validate_skill_version,
)


TASK_ID = "11111111-1111-4111-8111-111111111111"
EVENT_ID = "22222222-2222-4222-8222-222222222222"
TIMESTAMP = "2026-08-04T00:00:00.000000Z"
CONFIGURATION_SHA256 = (
    "d4df5d1c8e4b9c5398f6108becd9be0117e90b913425244d4ce8ad88b886e35f"
)


def descriptor(
    *,
    version: str = "1.2.3",
    scope: SkillScope = SkillScope.REPOSITORY,
    path: str = "skills/example-skill/SKILL.md",
) -> SkillDescriptor:
    name = "example-skill"
    description = "One bounded NFC description line"
    permissions: tuple[SkillPermission, ...] = ()
    body = "# Markdown body"
    source_sha256 = skill_source_content_sha256(
        name=name,
        version=version,
        description=description,
        permissions=permissions,
        markdown_content=body,
    )
    snapshot_id = skill_snapshot_id(
        name=name,
        version=version,
        description=description,
        scope=scope,
        source_relative_path=path,
        permissions=permissions,
        markdown_content=body,
    )
    return SkillDescriptor(
        snapshot_id=snapshot_id,
        metadata_schema_version=SKILL_METADATA_SCHEMA_VERSION,
        name=name,
        version=version,
        description=description,
        scope=scope,
        source_relative_path=path,
        permissions=permissions,
        source_content_sha256=source_sha256,
        markdown_content=body,
    )


def operation(project_root: str = "/workspace") -> SkillOperationContext:
    return SkillOperationContext(
        operation_task_id=TASK_ID,
        project_root=project_root,
        actor="tester",
        trace_id="trace-v2.2",
    )


class SkillContractTests(unittest.TestCase):
    def test_frozen_contract_field_order_is_explicit(self) -> None:
        self.assertEqual(
            tuple(field.name for field in dataclasses.fields(SkillDescriptor)),
            (
                "snapshot_id",
                "metadata_schema_version",
                "name",
                "version",
                "description",
                "scope",
                "source_relative_path",
                "permissions",
                "source_content_sha256",
                "markdown_content",
            ),
        )
        value = descriptor()
        with self.assertRaises(dataclasses.FrozenInstanceError):
            value.name = "changed"  # type: ignore[misc]
        self.assertNotIn("# Markdown body", repr(value))

    def test_skill_source_and_snapshot_goldens(self) -> None:
        value = descriptor()
        self.assertEqual(
            value.source_content_sha256,
            "792469d8a626537e9a3b85cf386f4237b2745a58aa5fcaf5082b99ff96d80692",
        )
        self.assertEqual(
            value.snapshot_id,
            "fb9f865e5da474b399c002a1758f2e89dafef28cb474d86cf7dd7ce678546a73",
        )
        self.assertEqual(
            value.canonical_metadata_json,
            '{"description":"One bounded NFC description line","name":"example-skill",'
            '"permissions":[],"schema_version":1,"version":"1.2.3"}',
        )
        self.assertEqual(
            canonicalize_skill_source(
                name=value.name,
                version=value.version,
                description=value.description,
                permissions=value.permissions,
                markdown_content=value.markdown_content,
            ),
            "---\nschema-version: 1\nname: example-skill\nversion: 1.2.3\n"
            "description: One bounded NFC description line\npermissions: []\n"
            "---\n# Markdown body",
        )

    def test_binding_observation_and_build_goldens(self) -> None:
        binding_id = skill_source_binding_id(
            configured_root_id="repo-skills",
            scope=SkillScope.REPOSITORY,
            project_root="/workspace",
            source_relative_path="skills/example-skill/SKILL.md",
            name="example-skill",
            version="1.2.3",
        )
        self.assertEqual(
            binding_id,
            "2184884416f3a8064b4f8cedc56bc716f5e78ce789951a93c6cb8926e7b8499a",
        )
        observation_id = skill_source_observation_id(
            configuration_sha256=CONFIGURATION_SHA256,
            source_binding_id=binding_id,
        )
        self.assertEqual(
            observation_id,
            "a005102c03da1726e9464e75011d1278682be2a3c0ad6b077309c171c23d0791",
        )
        self.assertEqual(
            skill_registry_build_id(
                configuration_sha256=CONFIGURATION_SHA256,
                project_root="/workspace",
                observation_ids=(observation_id,),
            ),
            "b01b3a8aad30a33682cdccc2acb3fd272d66d14d017de30a39abc4606c70518d",
        )

    def test_descriptor_rejects_digest_contradictions(self) -> None:
        value = descriptor()
        fields = {field.name: getattr(value, field.name) for field in dataclasses.fields(value)}
        fields["source_content_sha256"] = "0" * 64
        with self.assertRaisesRegex(ValidationError, "source_content_sha256"):
            SkillDescriptor(**fields)
        fields["source_content_sha256"] = value.source_content_sha256
        fields["snapshot_id"] = "0" * 64
        with self.assertRaisesRegex(ValidationError, "snapshot_id"):
            SkillDescriptor(**fields)

    def test_semver_precedence_and_exact_tie_break(self) -> None:
        versions = (
            "1.0.0-alpha",
            "1.0.0-alpha.1",
            "1.0.0-alpha.beta",
            "1.0.0-beta",
            "1.0.0-beta.2",
            "1.0.0-beta.11",
            "1.0.0-rc.1",
            "1.0.0",
        )
        self.assertEqual(tuple(sorted(versions, key=skill_semver_sort_key)), versions)
        ties = ("1.0.0", "1.0.0+Build", "1.0.0+build")
        self.assertEqual(tuple(sorted(reversed(ties), key=skill_semver_sort_key)), ties)

    def test_semver_rejects_noncanonical_text(self) -> None:
        for value in (
            "01.0.0",
            "1.00.0",
            "1.0.00",
            "1.0",
            "v1.0.0",
            "1.0.0-01",
            "1.0.0-",
            "1.0.0+",
            "1.0.0_a",
            "１.0.0",
        ):
            with self.subTest(value=value), self.assertRaises(ValidationError):
                validate_skill_version(value)

    def test_operation_accepts_exact_linux_and_windows_roots(self) -> None:
        self.assertEqual(validate_skill_absolute_path("/"), "/")
        self.assertEqual(validate_skill_absolute_path("/workspace/A"), "/workspace/A")
        self.assertEqual(validate_skill_absolute_path("C:\\"), "C:\\")
        self.assertEqual(
            validate_skill_absolute_path("C:\\Work\\Project"),
            "C:\\Work\\Project",
        )
        self.assertEqual(operation("C:\\Work").project_root, "C:\\Work")

    def test_operation_rejects_alias_path_spellings(self) -> None:
        for value in (
            "workspace",
            "/workspace/",
            "/workspace//x",
            "/workspace/../x",
            "c:\\Work",
            "C:/Work",
            "C:\\Work\\",
            "C:\\AUX.txt",
            "C:\\Work\\.",
            "\\\\server\\share",
        ):
            with self.subTest(value=value), self.assertRaises(ValidationError):
                validate_skill_absolute_path(value)

    def test_source_path_is_exact_nfc_skill_file(self) -> None:
        self.assertEqual(
            validate_skill_source_relative_path("skills/x/SKILL.md"),
            "skills/x/SKILL.md",
        )
        for value in ("/skills/x/SKILL.md", "skills//x/SKILL.md", "x/../SKILL.md", "x/skill.md"):
            with self.subTest(value=value), self.assertRaises(ValidationError):
                validate_skill_source_relative_path(value)

    def test_permissions_are_tuple_only_unique_and_ordered(self) -> None:
        good = (SkillPermission.WORKSPACE_READ, SkillPermission.GIT_READ)
        value = descriptor()
        self.assertEqual(value.permissions, ())
        with self.assertRaises(ValidationError):
            canonicalize_skill_metadata(
                name="example",
                version="1.0.0",
                description="Example",
                permissions=list(good),
            )
        for bad in ((good[1], good[0]), (good[0], good[0])):
            with self.assertRaises(ValidationError):
                canonicalize_skill_metadata(
                    name="example",
                    version="1.0.0",
                    description="Example",
                    permissions=bad,
                )

    def test_build_validates_membership_digest_and_order(self) -> None:
        first = descriptor(version="1.0.0")
        second = descriptor(version="2.0.0")
        observations = ("1" * 64, "2" * 64)
        entries = (
            SkillRegistryEntry(first, "repo-skills", observations[0]),
            SkillRegistryEntry(second, "repo-skills", observations[1]),
        )
        build_id = skill_registry_build_id(
            configuration_sha256=CONFIGURATION_SHA256,
            project_root="/workspace",
            observation_ids=observations,
        )
        build = SkillRegistryBuild(
            build_id=build_id,
            configuration_sha256=CONFIGURATION_SHA256,
            project_root="/workspace",
            created_at=TIMESTAMP,
            origin_task_id=TASK_ID,
            origin_event_id=EVENT_ID,
            entries=entries,
        )
        self.assertLess(
            skill_registry_entry_sort_key(build.entries[0]),
            skill_registry_entry_sort_key(build.entries[1]),
        )
        with self.assertRaises(ValidationError):
            dataclasses.replace(build, entries=tuple(reversed(entries)))
        with self.assertRaises(ValidationError):
            dataclasses.replace(build, build_id="0" * 64)

    def test_observation_enforces_scope_project_relation(self) -> None:
        base = dict(
            source_observation_id="1" * 64,
            snapshot_id=descriptor().snapshot_id,
            configuration_sha256=CONFIGURATION_SHA256,
            configured_root_id="repo-skills",
            source_relative_path="skills/example-skill/SKILL.md",
            first_observed_task_id=TASK_ID,
            first_observed_at=TIMESTAMP,
        )
        SkillSourceObservation(
            **base,
            scope=SkillScope.REPOSITORY,
            project_root="/workspace",
        )
        SkillSourceObservation(
            **base,
            scope=SkillScope.ADMINISTRATOR,
            project_root=None,
        )
        with self.assertRaises(ValidationError):
            SkillSourceObservation(
                **base,
                scope=SkillScope.ADMINISTRATOR,
                project_root="/workspace",
            )

    def test_request_and_result_surfaces_are_exact(self) -> None:
        op = operation()
        SkillRegistryRefreshRequest(op)
        reference = SkillSnapshotReference(
            source_observation_id="1" * 64,
            configured_root_id="repo-skills",
            snapshot_id=descriptor().snapshot_id,
            source_content_sha256=descriptor().source_content_sha256,
        )
        SkillSnapshotLookupRequest(
            operation=op,
            source_observation_id=reference.source_observation_id,
            configured_root_id=reference.configured_root_id,
            snapshot_id=reference.snapshot_id,
            source_content_sha256=reference.source_content_sha256,
        )
        SkillVersionLookupRequest(
            operation=op,
            build_id="2" * 64,
            scope=SkillScope.REPOSITORY,
            configured_root_id="repo-skills",
            source_relative_path="skills/example-skill/SKILL.md",
            name="example-skill",
            version="1.2.3",
        )
        request = SkillListRequest(
            operation=op,
            build_id="2" * 64,
            enabled_scopes=(SkillScope.REPOSITORY,),
            result_limit=MAX_SKILL_REGISTRY_ENTRIES,
        )
        SkillListResult(request.build_id, request.enabled_scopes, 0, ())
        with self.assertRaises(ValidationError):
            dataclasses.replace(request, enabled_scopes=())
        with self.assertRaises(ValidationError):
            dataclasses.replace(request, enabled_scopes=(SkillScope.ADMINISTRATOR, SkillScope.REPOSITORY))

    def test_failure_is_finite_and_bounded(self) -> None:
        error = SkillRegistryError(SkillFailureCode.BUILD_NOT_FOUND, "build not found")
        self.assertIs(error.code, SkillFailureCode.BUILD_NOT_FOUND)
        with self.assertRaises(ValueError):
            SkillRegistryError("unknown", "message")
        with self.assertRaises(ValueError):
            SkillRegistryError(SkillFailureCode.INVALID_CONTRACT, "x" * 2_049)


if __name__ == "__main__":
    unittest.main()
