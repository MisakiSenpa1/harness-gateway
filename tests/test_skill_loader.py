from __future__ import annotations

import itertools
import os
import stat
import sys
import tempfile
import unittest
from dataclasses import dataclass, field
from pathlib import Path
from unittest.mock import patch
from types import SimpleNamespace


ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from harness_gateway.core.contracts import (
    MAX_SKILL_SOURCE_BYTES,
    SkillFailureCode,
    SkillRegistryError,
    SkillScope,
)
from harness_gateway.skills.config import (
    SkillRegistryConfiguration,
    SkillRootConfiguration,
)
from harness_gateway.skills.loader import (
    FilesystemDirectoryName,
    FilesystemIdentity,
    SkillLoader,
    _FilesystemFailure,
    load_skill_registry,
)
from harness_gateway.skills._windows_fs import WindowsSecureFilesystemAdapter
from harness_gateway.skills._linux_fs import LinuxSecureFilesystemAdapter


def skill_source(
    name: str,
    body: str | None = None,
    *,
    version: str = "1.0.0",
) -> bytes:
    markdown = body if body is not None else f"# {name}\n"
    return (
        "---\n"
        "schema-version: 1\n"
        f"name: {name}\n"
        f"version: {version}\n"
        f"description: {name} description\n"
        "permissions: []\n"
        "---\n"
        f"{markdown}"
    ).encode("utf-8")


_IDENTIFIERS = itertools.count(1)


@dataclass(slots=True)
class FakeNode:
    kind: str
    identity: int = field(default_factory=lambda: next(_IDENTIFIERS))
    volume: str = "volume-a"
    content: bytes = b""
    link_count: int = 1
    modified: int = 1
    changed: int = 1
    children: dict[str, "FakeNode"] = field(default_factory=dict)
    alternates: dict[str, str] = field(default_factory=dict)

    @classmethod
    def directory(cls, **children: "FakeNode") -> "FakeNode":
        return cls("directory", children=dict(children))

    @classmethod
    def regular(cls, content: bytes = b"ignored", **kwargs: object) -> "FakeNode":
        return cls("regular", content=content, **kwargs)


class FakeSecureAdapter:
    platform_family = "linux"

    def __init__(
        self,
        root: FakeNode,
        *,
        reverse_enumeration: bool = False,
        second_pass_mutation=None,
        mutation_anchor_open: int = 3,
        probe_failure: SkillFailureCode | None = None,
    ) -> None:
        self.root = root
        self.reverse_enumeration = reverse_enumeration
        self.second_pass_mutation = second_pass_mutation
        self.mutation_anchor_open = mutation_anchor_open
        self.probe_failure = probe_failure
        self.anchor_opens = 0
        self.opens = 0
        self.probes = 0
        self.closed = 0

    def probe(self) -> None:
        self.probes += 1
        if self.probe_failure is not None:
            raise _FilesystemFailure(self.probe_failure, "fake capability unavailable")

    def open_anchor(self, anchor: str) -> object:
        if anchor != "/":
            raise _FilesystemFailure(SkillFailureCode.PATH_ESCAPE, "fake anchor invalid")
        self.anchor_opens += 1
        self.opens += 1
        if (
            self.anchor_opens == self.mutation_anchor_open
            and self.second_pass_mutation is not None
        ):
            self.second_pass_mutation()
        return self.root

    def enumerate_directory(self, handle: object):
        node = self._node(handle)
        if node.kind != "directory":
            raise _FilesystemFailure(SkillFailureCode.SOURCE_UNREADABLE, "not a directory")
        names = list(node.children)
        if self.reverse_enumeration:
            names.reverse()
        return iter(
            FilesystemDirectoryName(name, node.alternates.get(name)) for name in names
        )

    def open_directory(self, parent: object, name: str) -> object:
        node = self._child(parent, name)
        if node.kind == "link":
            raise _FilesystemFailure(
                SkillFailureCode.LINK_OR_REPARSE_REJECTED,
                "fake link rejected",
            )
        if node.kind != "directory":
            raise _FilesystemFailure(SkillFailureCode.SOURCE_UNREADABLE, "not a directory")
        self.opens += 1
        return node

    def open_entry(self, parent: object, name: str) -> object:
        node = self._child(parent, name)
        self.opens += 1
        return node

    def identity(self, handle: object) -> FilesystemIdentity:
        node = self._node(handle)
        return FilesystemIdentity(
            self.platform_family,
            node.volume,
            f"file-{node.identity}",
            node.kind,
            node.link_count,
            len(node.content),
            node.modified,
            node.changed,
        )

    def read_file(self, handle: object, maximum_bytes: int) -> bytes:
        node = self._node(handle)
        if node.kind != "regular":
            raise _FilesystemFailure(SkillFailureCode.SOURCE_UNREADABLE, "not a file")
        return node.content[:maximum_bytes]

    def close(self, handle: object) -> None:
        self.closed += 1

    @staticmethod
    def _node(value: object) -> FakeNode:
        if not isinstance(value, FakeNode):
            raise _FilesystemFailure(SkillFailureCode.SOURCE_UNREADABLE, "invalid handle")
        return value

    def _child(self, parent: object, name: str) -> FakeNode:
        node = self._node(parent)
        try:
            return node.children[name]
        except KeyError as exc:
            raise _FilesystemFailure(
                SkillFailureCode.SOURCE_MISSING,
                "fake child missing",
                exc,
            ) from exc


def fake_tree(skill_root: FakeNode | None = None) -> tuple[FakeNode, FakeNode]:
    skills = skill_root if skill_root is not None else FakeNode.directory()
    workspace = FakeNode.directory(skills=skills)
    return FakeNode.directory(workspace=workspace), skills


def configuration() -> SkillRegistryConfiguration:
    return SkillRegistryConfiguration(
        (
            SkillRootConfiguration(
                "repo-skills",
                SkillScope.REPOSITORY,
                "skills",
                platform_family="linux",
            ),
        )
    )


def multi_root_configuration(*paths: str) -> SkillRegistryConfiguration:
    return SkillRegistryConfiguration(
        tuple(
            SkillRootConfiguration(
                f"repo-{index:02d}",
                SkillScope.REPOSITORY,
                path,
                platform_family="linux",
            )
            for index, path in enumerate(paths)
        )
    )


class SkillLoaderTests(unittest.TestCase):
    def test_breadth_first_unsigned_name_order_and_exact_filename(self) -> None:
        root_skill = FakeNode.regular(skill_source("root-skill"))
        hidden = FakeNode.directory(**{"SKILL.md": FakeNode.regular(skill_source("hidden-skill"))})
        alpha = FakeNode.directory(**{"SKILL.md": FakeNode.regular(skill_source("alpha-skill"))})
        beta = FakeNode.directory(**{"SKILL.md": FakeNode.regular(skill_source("beta-skill"))})
        skills = FakeNode.directory(
            **{
                "z-ignore.txt": FakeNode.regular(),
                "OTHER.md": FakeNode.regular(skill_source("ignored-lowercase")),
                "beta": beta,
                "SKILL.md": root_skill,
                "alpha": alpha,
                ".hidden": hidden,
            }
        )
        root, _ = fake_tree(skills)
        first = SkillLoader(
            configuration(),
            FakeSecureAdapter(root, reverse_enumeration=True),
        ).load("/workspace")
        second = SkillLoader(
            configuration(),
            FakeSecureAdapter(root, reverse_enumeration=False),
        ).load("/workspace")
        try:
            self.assertEqual(
                (
                    ".hidden/SKILL.md",
                    "SKILL.md",
                    "alpha/SKILL.md",
                    "beta/SKILL.md",
                ),
                tuple(
                    item.descriptor.source_relative_path
                    for item in first.prepared_registry.sources
                ),
            )
            self.assertEqual(
                (
                    "SKILL.md",
                    ".hidden/SKILL.md",
                    "alpha/SKILL.md",
                    "beta/SKILL.md",
                ),
                tuple(
                    item.relative_path
                    for item in first.prepared_registry.manifest.candidates
                ),
            )
            self.assertEqual(
                first.prepared_registry.manifest,
                second.prepared_registry.manifest,
            )
            self.assertEqual(4, len(first.prepared_registry.sources))
        finally:
            first.close()
            second.close()

    def test_revalidator_accepts_identical_second_pass_and_is_one_shot(self) -> None:
        root, skills = fake_tree(
            FakeNode.directory(**{"SKILL.md": FakeNode.regular(skill_source("example"))})
        )
        adapter = FakeSecureAdapter(root)
        loaded = SkillLoader(configuration(), adapter).load("/workspace")
        loaded.source_revalidator()
        self.assertEqual(4, adapter.anchor_opens)
        self.assertEqual(adapter.opens, adapter.closed)
        self.assertGreater(adapter.closed, 0)
        with self.assertRaises(SkillRegistryError) as raised:
            loaded.source_revalidator()
        self.assertEqual(SkillFailureCode.INVALID_CONTRACT, raised.exception.code)
        self.assertIn("SKILL.md", skills.children)

    def test_exact_skill_filename_and_conflict_rules(self) -> None:
        root, _ = fake_tree(
            FakeNode.directory(**{"skill.md": FakeNode.regular(skill_source("lower"))})
        )
        loaded = SkillLoader(configuration(), FakeSecureAdapter(root)).load("/workspace")
        try:
            self.assertEqual((), loaded.prepared_registry.sources)
        finally:
            loaded.close()

        same = skill_source("example")
        workspace = FakeNode.directory(
            **{
                "skills-a": FakeNode.directory(
                    example=FakeNode.directory(**{"SKILL.md": FakeNode.regular(same)})
                ),
                "skills-b": FakeNode.directory(
                    example=FakeNode.directory(**{"SKILL.md": FakeNode.regular(same)})
                ),
            }
        )
        root = FakeNode.directory(workspace=workspace)
        with self.assertRaises(SkillRegistryError) as raised:
            SkillLoader(
                multi_root_configuration("skills-a", "skills-b"),
                FakeSecureAdapter(root),
            ).load("/workspace")
        self.assertEqual(SkillFailureCode.DUPLICATE_IDENTITY, raised.exception.code)

        workspace.children["skills-b"].children["example"].children[
            "SKILL.md"
        ].content = skill_source("example", "# changed\n")
        with self.assertRaises(SkillRegistryError) as raised:
            SkillLoader(
                multi_root_configuration("skills-a", "skills-b"),
                FakeSecureAdapter(root),
            ).load("/workspace")
        self.assertEqual(
            SkillFailureCode.SAME_VERSION_DIFFERENT_CONTENT,
            raised.exception.code,
        )

    def test_prepared_sources_use_frozen_six_field_semver_order(self) -> None:
        versions = ("1.0.0+z", "1.0.0-alpha", "1.0.0+a")
        workspace_children: dict[str, FakeNode] = {}
        paths: list[str] = []
        for index, version in enumerate(versions):
            path = f"skills-{index}"
            paths.append(path)
            workspace_children[path] = FakeNode.directory(
                example=FakeNode.directory(
                    **{
                        "SKILL.md": FakeNode.regular(
                            skill_source("example", version=version)
                        )
                    }
                )
            )
        root = FakeNode.directory(workspace=FakeNode.directory(**workspace_children))
        loaded = SkillLoader(
            multi_root_configuration(*paths),
            FakeSecureAdapter(root, reverse_enumeration=True),
        ).load("/workspace")
        try:
            self.assertEqual(
                ("1.0.0-alpha", "1.0.0+a", "1.0.0+z"),
                tuple(source.descriptor.version for source in loaded.prepared_registry.sources),
            )
        finally:
            loaded.close()

    def test_second_pass_source_and_directory_mutations_have_distinct_codes(self) -> None:
        source_node = FakeNode.regular(skill_source("example"))
        root, skills = fake_tree(FakeNode.directory(**{"SKILL.md": source_node}))

        def change_source() -> None:
            source_node.content += b"changed"
            source_node.changed += 1
            source_node.modified += 1

        loaded = SkillLoader(
            configuration(),
            FakeSecureAdapter(root, second_pass_mutation=change_source),
        ).load("/workspace")
        with self.assertRaises(SkillRegistryError) as raised:
            loaded.source_revalidator()
        self.assertEqual(
            SkillFailureCode.SOURCE_CHANGED_DURING_READ,
            raised.exception.code,
        )

        source_node = FakeNode.regular(skill_source("example"))
        root, skills = fake_tree(FakeNode.directory(**{"SKILL.md": source_node}))

        def insert_entry() -> None:
            skills.children["inserted.txt"] = FakeNode.regular()
            skills.changed += 1
            skills.modified += 1

        loaded = SkillLoader(
            configuration(),
            FakeSecureAdapter(root, second_pass_mutation=insert_entry),
        ).load("/workspace")
        with self.assertRaises(SkillRegistryError) as raised:
            loaded.source_revalidator()
        self.assertEqual(
            SkillFailureCode.DIRECTORY_CHANGED_DURING_SCAN,
            raised.exception.code,
        )

    def test_second_pass_root_replacement_and_configured_component_alias(self) -> None:
        root, _ = fake_tree(
            FakeNode.directory(**{"SKILL.md": FakeNode.regular(skill_source("example"))})
        )

        def replace_root() -> None:
            root.children["workspace"].children["skills"] = FakeNode.directory(
                **{"SKILL.md": FakeNode.regular(skill_source("example"))}
            )

        loaded = SkillLoader(
            configuration(),
            FakeSecureAdapter(root, second_pass_mutation=replace_root),
        ).load("/workspace")
        with self.assertRaises(SkillRegistryError) as raised:
            loaded.source_revalidator()
        self.assertEqual(SkillFailureCode.ROOT_CHANGED, raised.exception.code)

        workspace = FakeNode.directory(Skills=FakeNode.directory())
        alias_root = FakeNode.directory(workspace=workspace)
        with self.assertRaises(SkillRegistryError) as raised:
            SkillLoader(configuration(), FakeSecureAdapter(alias_root)).load("/workspace")
        self.assertEqual(SkillFailureCode.PATH_ALIAS_COLLISION, raised.exception.code)

    def test_same_pass_namespace_replacement_and_wide_failure_close_handles(self) -> None:
        original_source = FakeNode.regular(skill_source("example"))
        root, skills = fake_tree(
            FakeNode.directory(**{"SKILL.md": original_source})
        )

        class ReplacingAdapter(FakeSecureAdapter):
            replaced = False

            def enumerate_directory(self, handle: object):
                iterator = super().enumerate_directory(handle)
                if handle is skills and not self.replaced:
                    self.replaced = True
                    self.root.children["workspace"].children[
                        "skills"
                    ] = FakeNode.directory(
                        **{
                            "SKILL.md": FakeNode.regular(
                                skill_source("example")
                            )
                        }
                    )
                return iterator

        adapter = ReplacingAdapter(root)
        with self.assertRaises(SkillRegistryError) as raised:
            SkillLoader(configuration(), adapter).load("/workspace")
        self.assertEqual(SkillFailureCode.ROOT_CHANGED, raised.exception.code)
        self.assertEqual(adapter.opens, adapter.closed)

        queued = {
            f"dir-{index:04d}": FakeNode.directory() for index in range(128)
        }
        queued["zz-special"] = FakeNode("special")
        root, _ = fake_tree(FakeNode.directory(**queued))
        adapter = FakeSecureAdapter(root)
        with self.assertRaises(SkillRegistryError) as raised:
            SkillLoader(configuration(), adapter).load("/workspace")
        self.assertEqual(SkillFailureCode.SOURCE_UNREADABLE, raised.exception.code)
        self.assertEqual(adapter.opens, adapter.closed)

    def test_identity_failure_paths_close_every_acquired_handle(self) -> None:
        root, skills = fake_tree(FakeNode.directory())

        class RootIdentityFailureAdapter(FakeSecureAdapter):
            def identity(self, handle: object) -> FilesystemIdentity:
                if handle is skills:
                    raise _FilesystemFailure(
                        SkillFailureCode.SOURCE_UNREADABLE,
                        "injected root identity failure",
                    )
                return super().identity(handle)

        adapter = RootIdentityFailureAdapter(root)
        with self.assertRaises(SkillRegistryError):
            SkillLoader(configuration(), adapter).load("/workspace")
        self.assertEqual(adapter.opens, adapter.closed)

        root, _ = fake_tree(FakeNode.directory())

        class ProjectRecheckFailureAdapter(FakeSecureAdapter):
            project_identity_calls = 0

            def identity(self, handle: object) -> FilesystemIdentity:
                if handle is self.root.children["workspace"]:
                    self.project_identity_calls += 1
                    if self.project_identity_calls == 2:
                        raise _FilesystemFailure(
                            SkillFailureCode.SOURCE_UNREADABLE,
                            "injected project identity failure",
                        )
                return super().identity(handle)

        adapter = ProjectRecheckFailureAdapter(root)
        with self.assertRaises(SkillRegistryError):
            SkillLoader(configuration(), adapter).load("/workspace")
        self.assertEqual(adapter.opens, adapter.closed)

        workspace = FakeNode.directory(**{"Program Files": FakeNode.directory()})
        workspace.alternates["Program Files"] = "PROGRA~1"
        for alias_path in ("PROGRA~1", "progra~1"):
            short_name_configuration = SkillRegistryConfiguration(
                (
                    SkillRootConfiguration(
                        "repo-skills",
                        SkillScope.REPOSITORY,
                        alias_path,
                        platform_family="linux",
                    ),
                )
            )
            with self.subTest(alias_path=alias_path):
                with self.assertRaises(SkillRegistryError) as raised:
                    SkillLoader(
                        short_name_configuration,
                        FakeSecureAdapter(FakeNode.directory(workspace=workspace)),
                    ).load("/workspace")
                self.assertEqual(
                    SkillFailureCode.PATH_ALIAS_COLLISION,
                    raised.exception.code,
                )

    def test_alias_link_mount_special_and_hardlink_fail_closed(self) -> None:
        cases: list[tuple[FakeNode, SkillFailureCode]] = []
        cases.append(
            (
                FakeNode.directory(
                    Foo=FakeNode.regular(),
                    foo=FakeNode.regular(),
                ),
                SkillFailureCode.PATH_ALIAS_COLLISION,
            )
        )
        cases.append(
            (
                FakeNode.directory(link=FakeNode("link")),
                SkillFailureCode.LINK_OR_REPARSE_REJECTED,
            )
        )
        cases.append(
            (
                FakeNode.directory(other=FakeNode("directory", volume="volume-b")),
                SkillFailureCode.MOUNT_BOUNDARY_REJECTED,
            )
        )
        cases.append(
            (
                FakeNode.directory(pipe=FakeNode("special")),
                SkillFailureCode.SOURCE_UNREADABLE,
            )
        )
        cases.append(
            (
                FakeNode.directory(
                    **{
                        "SKILL.md": FakeNode.regular(
                            skill_source("hardlink"),
                            link_count=2,
                        )
                    }
                ),
                SkillFailureCode.DUPLICATE_PHYSICAL_SOURCE,
            )
        )
        duplicate = FakeNode.regular()
        cases.append(
            (
                FakeNode.directory(first=duplicate, second=duplicate),
                SkillFailureCode.DUPLICATE_PHYSICAL_SOURCE,
            )
        )
        for skill_root, expected in cases:
            root, _ = fake_tree(skill_root)
            with self.subTest(expected=expected):
                with self.assertRaises(SkillRegistryError) as raised:
                    SkillLoader(configuration(), FakeSecureAdapter(root)).load(
                        "/workspace"
                    )
                self.assertEqual(expected, raised.exception.code)

    def test_global_directory_entry_file_and_depth_limits(self) -> None:
        child = FakeNode.directory(**{"SKILL.md": FakeNode.regular(skill_source("child"))})
        root, _ = fake_tree(FakeNode.directory(child=child))
        with patch("harness_gateway.skills.loader.MAX_SKILL_DIRECTORIES", 1):
            with self.assertRaises(SkillRegistryError) as raised:
                SkillLoader(configuration(), FakeSecureAdapter(root)).load("/workspace")
        self.assertEqual(SkillFailureCode.DIRECTORY_LIMIT_EXCEEDED, raised.exception.code)

        root, _ = fake_tree(FakeNode.directory(one=FakeNode.regular()))
        with patch("harness_gateway.skills.loader.MAX_SKILL_DIRECTORY_ENTRIES", 2):
            with self.assertRaises(SkillRegistryError) as raised:
                SkillLoader(configuration(), FakeSecureAdapter(root)).load("/workspace")
        self.assertEqual(SkillFailureCode.ENTRY_LIMIT_EXCEEDED, raised.exception.code)

        root, _ = fake_tree(
            FakeNode.directory(
                **{
                    "SKILL.md": FakeNode.regular(skill_source("one")),
                    "child": FakeNode.directory(
                        **{"SKILL.md": FakeNode.regular(skill_source("two"))}
                    ),
                }
            )
        )
        with patch("harness_gateway.skills.loader.MAX_SKILL_FILES", 1):
            with self.assertRaises(SkillRegistryError) as raised:
                SkillLoader(configuration(), FakeSecureAdapter(root)).load("/workspace")
        self.assertEqual(SkillFailureCode.FILE_LIMIT_EXCEEDED, raised.exception.code)

        deepest = FakeNode.directory()
        cursor = deepest
        for index in reversed(range(9)):
            cursor = FakeNode.directory(**{f"d{index}": cursor})
        root, _ = fake_tree(cursor)
        with self.assertRaises(SkillRegistryError) as raised:
            SkillLoader(configuration(), FakeSecureAdapter(root)).load("/workspace")
        self.assertEqual(SkillFailureCode.DISCOVERY_DEPTH_EXCEEDED, raised.exception.code)

    def test_published_global_count_boundaries_are_inclusive(self) -> None:
        accepted_entries = FakeNode.directory(
            **{f"entry-{index:04d}": FakeNode.regular() for index in range(4_094)}
        )
        root, _ = fake_tree(accepted_entries)
        loaded = SkillLoader(configuration(), FakeSecureAdapter(root)).load("/workspace")
        loaded.close()

        rejected_entries = FakeNode.directory(
            **{f"entry-{index:04d}": FakeNode.regular() for index in range(4_095)}
        )
        root, _ = fake_tree(rejected_entries)
        with self.assertRaises(SkillRegistryError) as raised:
            SkillLoader(configuration(), FakeSecureAdapter(root)).load("/workspace")
        self.assertEqual(SkillFailureCode.ENTRY_LIMIT_EXCEEDED, raised.exception.code)

        accepted_directories = FakeNode.directory(
            **{f"dir-{index:04d}": FakeNode.directory() for index in range(1_023)}
        )
        root, _ = fake_tree(accepted_directories)
        loaded = SkillLoader(configuration(), FakeSecureAdapter(root)).load("/workspace")
        loaded.close()

        rejected_directories = FakeNode.directory(
            **{f"dir-{index:04d}": FakeNode.directory() for index in range(1_024)}
        )
        root, _ = fake_tree(rejected_directories)
        with self.assertRaises(SkillRegistryError) as raised:
            SkillLoader(configuration(), FakeSecureAdapter(root)).load("/workspace")
        self.assertEqual(SkillFailureCode.DIRECTORY_LIMIT_EXCEEDED, raised.exception.code)

        def candidates(count: int) -> FakeNode:
            return FakeNode.directory(
                **{
                    f"source-{index:03d}": FakeNode.directory(
                        **{
                            "SKILL.md": FakeNode.regular(
                                skill_source(f"skill-{index:03d}")
                            )
                        }
                    )
                    for index in range(count)
                }
            )

        root, _ = fake_tree(candidates(256))
        loaded = SkillLoader(configuration(), FakeSecureAdapter(root)).load("/workspace")
        self.assertEqual(256, len(loaded.prepared_registry.sources))
        loaded.close()
        root, _ = fake_tree(candidates(257))
        with self.assertRaises(SkillRegistryError) as raised:
            SkillLoader(configuration(), FakeSecureAdapter(root)).load("/workspace")
        self.assertEqual(SkillFailureCode.FILE_LIMIT_EXCEEDED, raised.exception.code)

    def test_source_relative_path_and_depth_eight_boundaries(self) -> None:
        accepted_component = "a" * 4_087
        root, _ = fake_tree(
            FakeNode.directory(
                **{
                    accepted_component: FakeNode.directory(
                        **{"SKILL.md": FakeNode.regular(skill_source("path-limit"))}
                    )
                }
            )
        )
        loaded = SkillLoader(configuration(), FakeSecureAdapter(root)).load("/workspace")
        self.assertEqual(
            4_096,
            len(
                loaded.prepared_registry.sources[0].descriptor.source_relative_path.encode(
                    "utf-8"
                )
            ),
        )
        loaded.close()

        rejected_component = "a" * 4_088
        root, _ = fake_tree(
            FakeNode.directory(
                **{
                    rejected_component: FakeNode.directory(
                        **{"SKILL.md": FakeNode.regular(skill_source("path-over"))}
                    )
                }
            )
        )
        with self.assertRaises(SkillRegistryError) as raised:
            SkillLoader(configuration(), FakeSecureAdapter(root)).load("/workspace")
        self.assertEqual(SkillFailureCode.PATH_ESCAPE, raised.exception.code)

        depth_eight = FakeNode.directory(
            **{"SKILL.md": FakeNode.regular(skill_source("depth-eight"))}
        )
        for index in reversed(range(8)):
            depth_eight = FakeNode.directory(**{f"d{index}": depth_eight})
        root, _ = fake_tree(depth_eight)
        loaded = SkillLoader(configuration(), FakeSecureAdapter(root)).load("/workspace")
        self.assertEqual(1, len(loaded.prepared_registry.sources))
        loaded.close()

    def test_source_size_capability_and_missing_root_fail_before_partial_result(self) -> None:
        oversized = b"x" * (MAX_SKILL_SOURCE_BYTES + 1)
        root, _ = fake_tree(
            FakeNode.directory(**{"SKILL.md": FakeNode.regular(oversized)})
        )
        with self.assertRaises(SkillRegistryError) as raised:
            SkillLoader(configuration(), FakeSecureAdapter(root)).load("/workspace")
        self.assertEqual(SkillFailureCode.SOURCE_TOO_LARGE, raised.exception.code)

        root, _ = fake_tree()
        adapter = FakeSecureAdapter(
            root,
            probe_failure=SkillFailureCode.UNSUPPORTED_FILESYSTEM_SECURITY,
        )
        with self.assertRaises(SkillRegistryError) as raised:
            SkillLoader(configuration(), adapter).load("/workspace")
        self.assertEqual(
            SkillFailureCode.UNSUPPORTED_FILESYSTEM_SECURITY,
            raised.exception.code,
        )
        self.assertEqual(0, adapter.anchor_opens)

        missing_root = FakeNode.directory(workspace=FakeNode.directory())
        with self.assertRaises(SkillRegistryError) as raised:
            SkillLoader(configuration(), FakeSecureAdapter(missing_root)).load(
                "/workspace"
            )
        self.assertEqual(SkillFailureCode.ROOT_MISSING, raised.exception.code)

    def test_windows_drive_proof_failure_mapping_is_finite(self) -> None:
        class RemoteKernel:
            @staticmethod
            def GetDriveTypeW(anchor: str) -> int:
                return 4

        adapter = WindowsSecureFilesystemAdapter()
        adapter._functions_loaded = True
        adapter._kernel32 = RemoteKernel()
        with self.assertRaises(_FilesystemFailure) as raised:
            adapter._prove_local_drive("C:\\")
        self.assertEqual(SkillFailureCode.MOUNT_BOUNDARY_REJECTED, raised.exception.code)

        class FixedKernel:
            @staticmethod
            def GetDriveTypeW(anchor: str) -> int:
                return 3

        adapter._kernel32 = FixedKernel()
        with patch.object(adapter, "_query_dos_device", return_value=r"\??\C:\alias"):
            with self.assertRaises(_FilesystemFailure) as raised:
                adapter._prove_local_drive("C:\\")
        self.assertEqual(SkillFailureCode.PATH_ALIAS_COLLISION, raised.exception.code)

        class UnknownKernel:
            @staticmethod
            def GetDriveTypeW(anchor: str) -> int:
                return 0

        adapter._kernel32 = UnknownKernel()
        with self.assertRaises(_FilesystemFailure) as raised:
            adapter._prove_local_drive("C:\\")
        self.assertEqual(
            SkillFailureCode.UNSUPPORTED_FILESYSTEM_SECURITY,
            raised.exception.code,
        )

        class MultiMappingKernel:
            @staticmethod
            def QueryDosDeviceW(name: str, buffer: object, size: int) -> int:
                value = "\\Device\\HarddiskVolume1\x00\\Device\\Other\x00\x00"
                for index, character in enumerate(value):
                    buffer[index] = character  # type: ignore[index]
                return len(value)

        adapter._kernel32 = MultiMappingKernel()
        with (
            patch(
                "harness_gateway.skills._windows_fs.ctypes.set_last_error",
                create=True,
            ),
            self.assertRaises(_FilesystemFailure) as raised,
        ):
            adapter._query_dos_device("C:")
        self.assertEqual(
            SkillFailureCode.UNSUPPORTED_FILESYSTEM_SECURITY,
            raised.exception.code,
        )

    def test_linux_fstat_failure_closes_the_new_child_fd(self) -> None:
        adapter = LinuxSecureFilesystemAdapter()
        directory_stat = SimpleNamespace(
            st_mode=stat.S_IFDIR | 0o755,
            st_dev=1,
            st_ino=2,
        )
        failure = OSError(5, "injected fstat failure")
        with (
            patch.object(adapter, "_lstat", return_value=directory_stat),
            patch.object(adapter, "_directory_flags", return_value=0),
            patch.object(os, "open", return_value=42),
            patch.object(os, "fstat", side_effect=failure),
            patch.object(os, "close") as close,
        ):
            with self.assertRaises(_FilesystemFailure):
                adapter.open_directory(7, "child")
        close.assert_called_once_with(42)

    def test_linux_path_only_walk_upgrades_only_the_allowed_final_root(self) -> None:
        adapter = LinuxSecureFilesystemAdapter()
        path_flags = 0x1000
        directory_flags = 0x2000
        root_handles = iter((10, 11))
        open_calls: list[tuple[str, int, int | None]] = []
        stats = {
            10: SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_dev=1, st_ino=1),
            11: SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_dev=1, st_ino=1),
            12: SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_dev=1, st_ino=2),
            13: SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_dev=1, st_ino=3),
            14: SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_dev=1, st_ino=3),
        }

        def fake_open(name: str, flags: int, *, dir_fd: int | None = None) -> int:
            open_calls.append((name, flags, dir_fd))
            if name == "/" and flags == directory_flags:
                raise PermissionError(13, "Landlock denied READ_DIR on root")
            if name == "/" and flags == path_flags and dir_fd is None:
                return next(root_handles)
            if (name, flags, dir_fd) == ("sandbox", path_flags, 11):
                return 12
            if (name, flags, dir_fd) == ("project", path_flags, 12):
                return 13
            if (name, flags, dir_fd) == (".", directory_flags, 13):
                return 14
            raise AssertionError(f"unexpected open: {(name, flags, dir_fd)!r}")

        def fake_lstat(parent: int, name: str) -> object:
            child = {(11, "sandbox"): 12, (12, "project"): 13}[(parent, name)]
            return stats[child]

        fd_paths = {10: "/", 12: "/sandbox", 13: "/sandbox/project"}
        with (
            patch.object(sys, "platform", "linux"),
            patch.object(adapter, "_path_flags", return_value=path_flags),
            patch.object(adapter, "_directory_flags", return_value=directory_flags),
            patch.object(adapter, "_file_flags", return_value=0x3000),
            patch.object(adapter, "_mount_id", return_value=9),
            patch.object(adapter, "_lstat", side_effect=fake_lstat),
            patch.object(os, "open", side_effect=fake_open) as open_call,
            patch.object(os, "fstat", side_effect=lambda handle: stats[handle]),
            patch.object(
                os,
                "readlink",
                side_effect=lambda value: fd_paths[int(value.rsplit("/", 1)[1])],
            ),
            patch.object(os, "close") as close,
        ):
            with patch.object(os, "supports_dir_fd", {open_call}):
                adapter.probe()
                handle = adapter.open_absolute_directory("/sandbox/project")
                self.assertEqual(14, handle)
                adapter.close(handle)

        self.assertNotIn(("/", directory_flags, None), open_calls)
        self.assertEqual({10, 11, 12, 13, 14}, {call.args[0] for call in close.call_args_list})
        with self.assertRaises(_FilesystemFailure) as alias:
            adapter._verify_path_spelling("/Sandbox", "/sandbox")
        self.assertEqual(SkillFailureCode.PATH_ALIAS_COLLISION, alias.exception.code)

    def test_linux_directory_fd_enumeration_capability_failure_is_finite(self) -> None:
        adapter = LinuxSecureFilesystemAdapter()
        with patch.object(os, "scandir", side_effect=TypeError("fd unsupported")):
            with self.assertRaises(_FilesystemFailure) as raised:
                next(adapter.enumerate_directory(7))
        self.assertEqual(
            SkillFailureCode.UNSUPPORTED_FILESYSTEM_SECURITY,
            raised.exception.code,
        )

    @unittest.skipUnless(
        sys.platform == "win32" or sys.platform.startswith("linux"),
        "V2.2 has no secure adapter for this platform",
    )
    def test_native_supported_platform_no_follow_loader(self) -> None:
        platform_family = "windows" if sys.platform == "win32" else "linux"
        with tempfile.TemporaryDirectory(dir=ROOT) as temporary:
            project = Path(temporary)
            source_directory = project / "skills" / "example"
            source_directory.mkdir(parents=True)
            (source_directory / "SKILL.md").write_bytes(skill_source("native-example"))
            configured = SkillRegistryConfiguration(
                (
                    SkillRootConfiguration(
                        "repo-skills",
                        SkillScope.REPOSITORY,
                        "skills",
                        platform_family=platform_family,
                    ),
                )
            )
            loaded = load_skill_registry(configured, str(project))
            self.assertEqual(
                "native-example",
                loaded.prepared_registry.sources[0].descriptor.name,
            )
            loaded.source_revalidator()

    @unittest.skipUnless(
        sys.platform == "win32" or sys.platform.startswith("linux"),
        "V2.2 has no secure adapter for this platform",
    )
    def test_native_hard_linked_source_is_rejected(self) -> None:
        platform_family = "windows" if sys.platform == "win32" else "linux"
        with tempfile.TemporaryDirectory(dir=ROOT) as temporary:
            project = Path(temporary)
            source_directory = project / "skills" / "example"
            source_directory.mkdir(parents=True)
            source_path = source_directory / "SKILL.md"
            source_path.write_bytes(skill_source("native-hardlink"))
            (project / "retained-copy").hardlink_to(source_path)
            configured = SkillRegistryConfiguration(
                (
                    SkillRootConfiguration(
                        "repo-skills",
                        SkillScope.REPOSITORY,
                        "skills",
                        platform_family=platform_family,
                    ),
                )
            )
            with self.assertRaises(SkillRegistryError) as raised:
                load_skill_registry(configured, str(project))
            self.assertEqual(
                SkillFailureCode.DUPLICATE_PHYSICAL_SOURCE,
                raised.exception.code,
            )

    @unittest.skipUnless(
        sys.platform == "win32" or sys.platform.startswith("linux"),
        "V2.2 has no secure adapter for this platform",
    )
    def test_native_directory_link_is_rejected_when_fixture_is_available(self) -> None:
        platform_family = "windows" if sys.platform == "win32" else "linux"
        with tempfile.TemporaryDirectory(dir=ROOT) as temporary:
            project = Path(temporary)
            skills = project / "skills"
            target = project / "target"
            skills.mkdir()
            target.mkdir()
            (target / "SKILL.md").write_bytes(skill_source("linked"))
            try:
                (skills / "linked").symlink_to(target, target_is_directory=True)
            except OSError as exc:
                number = getattr(exc, "winerror", None)
                self.skipTest(
                    "real directory-link fixture unavailable: "
                    f"os_error={exc.errno if number is None else number}"
                )
            configured = SkillRegistryConfiguration(
                (
                    SkillRootConfiguration(
                        "repo-skills",
                        SkillScope.REPOSITORY,
                        "skills",
                        platform_family=platform_family,
                    ),
                )
            )
            with self.assertRaises(SkillRegistryError) as raised:
                load_skill_registry(configured, str(project))
            self.assertEqual(
                SkillFailureCode.LINK_OR_REPARSE_REJECTED,
                raised.exception.code,
            )


if __name__ == "__main__":
    unittest.main()
