from __future__ import annotations

import sys
import unittest
from dataclasses import FrozenInstanceError, fields
from pathlib import Path
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from harness_gateway.core.contracts import (
    SkillFailureCode,
    SkillRegistryError,
    SkillScope,
)
from harness_gateway.skills.config import (
    MAX_SKILL_ROOTS,
    SkillRegistryConfiguration,
    SkillRootConfiguration,
    validate_linux_absolute_skill_path,
    validate_repository_skill_path,
    validate_windows_absolute_skill_path,
)


class SkillConfigurationTests(unittest.TestCase):
    def root(
        self,
        root_id: str = "repo-skills",
        scope: SkillScope = SkillScope.REPOSITORY,
        path: str = "skills",
        platform: str = "linux",
    ) -> SkillRootConfiguration:
        return SkillRootConfiguration(
            root_id,
            scope,
            path,
            platform_family=platform,
        )

    def test_exact_root_fingerprint_goldens(self) -> None:
        cases = (
            (
                self.root(),
                "c42b5ef2f2c1d9aecafe1ef4a6822c6ef36389333bf63fe5761772c92a12b33b",
            ),
            (
                self.root(
                    "admin-skills",
                    SkillScope.ADMINISTRATOR,
                    "/opt/harness/skills",
                ),
                "058053bc0e1eb91b2edac2a8da12fb6f09377e655b1d5b729cc0bc07abccf2b4",
            ),
            (
                self.root(
                    "admin-skills",
                    SkillScope.ADMINISTRATOR,
                    r"C:\ProgramData\Harness\skills",
                    "windows",
                ),
                "46247c65a1d01fe20e4440d067aad8f811be7cdb1f0cc496280054b3e0892f03",
            ),
        )
        for root, expected in cases:
            with self.subTest(root=root):
                self.assertEqual(expected, root.configured_root_sha256)

    def test_configuration_digest_is_ordered_and_nonplaintext(self) -> None:
        roots = (
            self.root(),
            self.root(
                "admin-skills",
                SkillScope.ADMINISTRATOR,
                "/opt/harness/skills",
            ),
        )
        configuration = SkillRegistryConfiguration(roots)
        self.assertEqual(
            "55121ae940a7f0f3874c4c1420cc21ecfa1c96a633c4a753d6c5cef8ec94e7c4",
            configuration.configuration_sha256,
        )
        self.assertNotIn("/opt/harness/skills", repr(configuration.configuration_sha256))

    def test_configuration_values_are_frozen_slots_with_exact_public_fields(self) -> None:
        root = self.root(path="private/configured/path")
        configuration = SkillRegistryConfiguration((root,))
        self.assertEqual(
            {"root_id", "scope", "configured_path"},
            {field.name for field in fields(root)},
        )
        self.assertEqual({"roots"}, {field.name for field in fields(configuration)})
        self.assertFalse(hasattr(root, "__dict__"))
        self.assertNotIn(root.configured_path, repr(root))
        self.assertNotIn(root.configured_path, repr(configuration))
        with self.assertRaises(FrozenInstanceError):
            root.root_id = "changed"  # type: ignore[misc]

    def test_repository_path_grammar_accepts_only_relative_nfc_posix_text(self) -> None:
        for accepted in ("skills", "skills/team", ".hidden/SKILLs", "caf\u00e9"):
            with self.subTest(accepted=accepted):
                self.assertEqual(accepted, validate_repository_skill_path(accepted))
        rejected = (
            "",
            ".",
            "..",
            "/skills",
            "skills/",
            "skills//team",
            "skills/./team",
            "skills/../team",
            r"skills\team",
            "C:skills",
            "C:/skills",
            "caf\u0065\u0301",
            "skills\x00team",
            "skills\u007fteam",
            "skills\ufeffteam",
            "skills\ud800team",
        )
        for value in rejected:
            with self.subTest(rejected=repr(value)):
                with self.assertRaises(SkillRegistryError) as raised:
                    validate_repository_skill_path(value)
                self.assertEqual(
                    SkillFailureCode.INVALID_ROOT_CONFIGURATION,
                    raised.exception.code,
                )

    def test_linux_absolute_path_grammar(self) -> None:
        for accepted in ("/", "/opt", "/opt/Harness/skills", "/caf\u00e9"):
            self.assertEqual(accepted, validate_linux_absolute_skill_path(accepted))
        for rejected in (
            "opt/skills",
            "//opt",
            "/opt/",
            "/opt//skills",
            "/opt/./skills",
            "/opt/../skills",
            r"/opt\skills",
            "/caf\u0065\u0301",
        ):
            with self.subTest(rejected=rejected):
                with self.assertRaises(SkillRegistryError):
                    validate_linux_absolute_skill_path(rejected)

    def test_windows_absolute_path_grammar(self) -> None:
        for accepted in (
            "C:\\",
            r"C:\ProgramData",
            r"D:\Harness\skills",
            "C:\\caf\u00e9",
        ):
            self.assertEqual(accepted, validate_windows_absolute_skill_path(accepted))
        rejected = (
            r"c:\skills",
            "C:",
            "C:skills",
            r"\skills",
            r"\\server\share",
            r"\\?\C:\skills",
            r"\\.\C:\skills",
            r"\??\C:\skills",
            r"C:/skills",
            "C:\\skills\\",
            r"C:\skills\\team",
            r"C:\skills\.\team",
            r"C:\skills\..\team",
            r"C:\skills\file:stream",
            r"C:\skills\CON",
            r"C:\skills\con.txt",
            r"C:\skills\COM1.log",
            "C:\\skills\\trailing ",
            "C:\\skills\\trailing.",
            "C:\\caf\u0065\u0301",
        )
        for value in rejected:
            with self.subTest(rejected=repr(value)):
                with self.assertRaises(SkillRegistryError):
                    validate_windows_absolute_skill_path(value)

    def test_root_ids_scope_uniqueness_and_canonical_order(self) -> None:
        repository = self.root("a-repo")
        administrator = self.root(
            "z-admin",
            SkillScope.ADMINISTRATOR,
            "/srv/skills",
        )
        SkillRegistryConfiguration((repository, administrator))
        invalid_roots = (
            (self.root("z-repo"), self.root("a-repo")),
            (administrator, repository),
            (repository, repository),
        )
        for roots in invalid_roots:
            with self.subTest(roots=roots):
                with self.assertRaises(SkillRegistryError):
                    SkillRegistryConfiguration(roots)
        with self.assertRaises(SkillRegistryError):
            SkillRegistryConfiguration([repository])  # type: ignore[arg-type]

        for root_id in ("", "A", "-root", "root..child", "root/child", "r\u00f8ot"):
            with self.subTest(root_id=root_id):
                with self.assertRaises(SkillRegistryError):
                    self.root(root_id)

    def test_root_count_boundary(self) -> None:
        roots = tuple(self.root(f"r-{index:02d}") for index in range(MAX_SKILL_ROOTS))
        SkillRegistryConfiguration(roots)
        with self.assertRaises(SkillRegistryError) as raised:
            SkillRegistryConfiguration(roots + (self.root("r-extra"),))
        self.assertEqual(SkillFailureCode.ROOT_LIMIT_EXCEEDED, raised.exception.code)

    def test_configured_path_utf8_byte_boundaries_for_all_profiles(self) -> None:
        repository = "\u00e9" * 2_048
        linux = "/" + ("\u00e9" * 2_047) + "a"
        windows = "C:\\" + ("\u00e9" * 2_046) + "a"
        self.assertEqual(4_096, len(repository.encode("utf-8")))
        self.assertEqual(4_096, len(linux.encode("utf-8")))
        self.assertEqual(4_096, len(windows.encode("utf-8")))
        self.assertEqual(repository, validate_repository_skill_path(repository))
        self.assertEqual(linux, validate_linux_absolute_skill_path(linux))
        self.assertEqual(windows, validate_windows_absolute_skill_path(windows))
        for validator, value in (
            (validate_repository_skill_path, repository + "a"),
            (validate_linux_absolute_skill_path, linux + "a"),
            (validate_windows_absolute_skill_path, windows + "a"),
        ):
            with self.subTest(validator=validator.__name__):
                with self.assertRaises(SkillRegistryError):
                    validator(value)

    def test_lexical_failure_precedes_digest_construction_and_hides_path(self) -> None:
        sensitive = "/secret/operator/path/"
        with patch(
            "harness_gateway.skills.config._canonical_json",
            side_effect=AssertionError("digest must not run"),
        ):
            with self.assertRaises(SkillRegistryError) as raised:
                self.root(
                    "admin-skills",
                    SkillScope.ADMINISTRATOR,
                    sensitive,
                )
        self.assertNotIn("secret", str(raised.exception))
        self.assertNotIn(sensitive, repr(raised.exception))


if __name__ == "__main__":
    unittest.main()
