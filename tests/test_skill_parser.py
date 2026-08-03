from __future__ import annotations

import hashlib
import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from harness_gateway.core.contracts import (
    MAX_SKILL_SOURCE_BYTES,
    SkillFailureCode,
    SkillPermission,
    SkillRegistryError,
    SkillScope,
)
from harness_gateway.skills.loader import (
    canonical_skill_metadata_json,
    parse_skill_source,
)


def source(
    *,
    name: str = "example-skill",
    version: str = "1.2.3",
    description: str = "Example skill",
    permission_lines: str = "permissions: []",
    body: str = "# Body\n",
    newline: str = "\n",
) -> bytes:
    text = newline.join(
        (
            "---",
            "schema-version: 1",
            f"name: {name}",
            f"version: {version}",
            f"description: {description}",
            permission_lines.replace("\n", newline),
            "---",
        )
    ) + newline + body.replace("\n", newline)
    return text.encode("utf-8")


class SkillParserTests(unittest.TestCase):
    def parse(self, raw: bytes, path: str = "example/SKILL.md"):
        return parse_skill_source(
            raw,
            scope=SkillScope.REPOSITORY,
            source_relative_path=path,
        )

    def test_valid_source_golden_and_exact_body(self) -> None:
        descriptor = self.parse(source(body="# Body\n\nLiteral --- and # comment\n"))
        self.assertEqual("example-skill", descriptor.name)
        self.assertEqual("1.2.3", descriptor.version)
        self.assertEqual("# Body\n\nLiteral --- and # comment\n", descriptor.markdown_content)
        self.assertEqual(
            '{"description":"Example skill","name":"example-skill",'
            '"permissions":[],"schema_version":1,"version":"1.2.3"}',
            descriptor.canonical_metadata_json,
        )
        self.assertEqual(
            "f711ee7e618b729c4ebbc892d19ed39d4d02d2dc98979ecb3cc65b0c1dc23b39",
            descriptor.source_content_sha256,
        )
        self.assertEqual(
            "e00a5865be7253c4abf0b46bd89f5785f810e28190a507334f45c4678e33989a",
            descriptor.snapshot_id,
        )

    def test_lf_crlf_and_cr_normalize_to_one_identity(self) -> None:
        descriptors = tuple(
            self.parse(source(newline=newline))
            for newline in ("\n", "\r\n", "\r")
        )
        self.assertEqual(1, len({item.source_content_sha256 for item in descriptors}))
        self.assertEqual(1, len({item.snapshot_id for item in descriptors}))
        self.assertEqual("# Body\n", descriptors[0].markdown_content)

    def test_nonempty_permission_list_is_exact_and_canonical(self) -> None:
        descriptor = self.parse(
            source(
                permission_lines=(
                    "permissions:\n"
                    "  - workspace.read\n"
                    "  - command.execute\n"
                    "  - git.read"
                )
            )
        )
        self.assertEqual(
            (
                SkillPermission.WORKSPACE_READ,
                SkillPermission.COMMAND_EXECUTE,
                SkillPermission.GIT_READ,
            ),
            descriptor.permissions,
        )
        self.assertIn('"workspace.read"', canonical_skill_metadata_json(
            name=descriptor.name,
            version=descriptor.version,
            description=descriptor.description,
            permissions=descriptor.permissions,
        ))

    def test_bom_invalid_utf8_nul_and_feff_fail_closed(self) -> None:
        cases = (
            b"\xef\xbb\xbf" + source(),
            b"\xff" + source(),
            source(body="# \x00\n"),
            source(body="# \ufeff\n"),
        )
        for raw in cases:
            with self.subTest(raw=raw[:8]):
                with self.assertRaises(SkillRegistryError) as raised:
                    self.parse(raw)
                self.assertEqual(SkillFailureCode.INVALID_UTF8, raised.exception.code)

    def test_source_byte_boundary(self) -> None:
        prefix = source(body="")
        body_bytes = MAX_SKILL_SOURCE_BYTES - len(prefix)
        accepted = prefix + (b"x" * body_bytes)
        self.assertEqual(MAX_SKILL_SOURCE_BYTES, len(accepted))
        self.parse(accepted)
        with self.assertRaises(SkillRegistryError) as raised:
            self.parse(accepted + b"x")
        self.assertEqual(SkillFailureCode.SOURCE_TOO_LARGE, raised.exception.code)

    def test_opening_closing_and_body_delimiters_are_exact(self) -> None:
        cases = (
            (
                source().replace(b"---\n", b" ---\n", 1),
                SkillFailureCode.INVALID_METADATA_DELIMITER,
            ),
            (
                source().replace(b"\n---\n# Body", b"\n--\n# Body"),
                SkillFailureCode.INVALID_METADATA_DELIMITER,
            ),
            (source(body=""), SkillFailureCode.INVALID_METADATA_VALUE),
            (source(body=" \t\n"), SkillFailureCode.INVALID_METADATA_VALUE),
        )
        for raw, code in cases:
            with self.subTest(code=code):
                with self.assertRaises(SkillRegistryError) as raised:
                    self.parse(raw)
                self.assertEqual(code, raised.exception.code)

    def test_duplicate_unknown_reordered_and_missing_keys(self) -> None:
        valid = source()
        cases = (
            (
                valid.replace(
                    b"version: 1.2.3\n",
                    b"name: duplicate\nversion: 1.2.3\n",
                ),
                SkillFailureCode.DUPLICATE_METADATA_KEY,
            ),
            (
                valid.replace(b"version: 1.2.3", b"unknown: value"),
                SkillFailureCode.UNKNOWN_METADATA_KEY,
            ),
            (
                valid.replace(
                    b"name: example-skill\nversion: 1.2.3",
                    b"version: 1.2.3\nname: example-skill",
                ),
                SkillFailureCode.UNSUPPORTED_METADATA_STRUCTURE,
            ),
            (
                valid.replace(b"description: Example skill\n", b""),
                SkillFailureCode.UNSUPPORTED_METADATA_STRUCTURE,
            ),
        )
        for raw, expected in cases:
            with self.subTest(expected=expected):
                with self.assertRaises(SkillRegistryError) as raised:
                    self.parse(raw)
                self.assertEqual(expected, raised.exception.code)

    def test_unsupported_yaml_like_structures_are_inert_and_rejected(self) -> None:
        replacements = (
            "name: &anchor example-skill",
            "name: *anchor",
            "name: !!str example-skill",
            "name: {nested: value}",
            "name: [example-skill]",
            " name: example-skill",
            "name:\texample-skill",
            "name: \"example-skill\"",
        )
        for replacement in replacements:
            raw = source().replace(b"name: example-skill", replacement.encode("utf-8"))
            with self.subTest(replacement=replacement):
                with self.assertRaises(SkillRegistryError):
                    self.parse(raw)

    def test_name_description_and_semver_validation(self) -> None:
        invalid_names = ("Example", "example..skill", "example skill", "\u00e9xample")
        for name in invalid_names:
            with self.subTest(name=name):
                with self.assertRaises(SkillRegistryError) as raised:
                    self.parse(source(name=name))
                self.assertEqual(SkillFailureCode.INVALID_NAME, raised.exception.code)

        invalid_versions = (
            "1.2",
            "v1.2.3",
            "01.2.3",
            "1.2.3-01",
            "1.2.3-",
            "1.2.3+",
            "1.2.3_1",
            "1.2.3-\u03b2",
        )
        for version in invalid_versions:
            with self.subTest(version=version):
                with self.assertRaises(SkillRegistryError) as raised:
                    self.parse(source(version=version))
                self.assertEqual(SkillFailureCode.INVALID_VERSION, raised.exception.code)
        for version in ("0.0.0", "1.2.3-alpha.1", "1.2.3+Build.7", "1.2.3-rc.1+meta"):
            self.assertEqual(version, self.parse(source(version=version)).version)

        for description in (" leading", "trailing ", "line\ttext", "caf\u0065\u0301"):
            with self.subTest(description=description):
                with self.assertRaises(SkillRegistryError) as raised:
                    self.parse(source(description=description))
                self.assertEqual(SkillFailureCode.INVALID_METADATA_VALUE, raised.exception.code)

    def test_permission_failures_and_count_first_ceiling(self) -> None:
        cases = (
            (
                "permissions:\n  - workspace.read\n  - workspace.read",
                SkillFailureCode.DUPLICATE_PERMISSION,
            ),
            (
                "permissions:\n  - git.read\n  - workspace.read",
                SkillFailureCode.INVALID_PERMISSION,
            ),
            (
                "permissions:\n  - unknown.permission",
                SkillFailureCode.INVALID_PERMISSION,
            ),
            ("permissions:", SkillFailureCode.INVALID_PERMISSION),
            ("permissions: [workspace.read]", SkillFailureCode.UNSUPPORTED_METADATA_STRUCTURE),
            ("permissions:\n - workspace.read", SkillFailureCode.UNSUPPORTED_METADATA_STRUCTURE),
        )
        for permission_lines, expected in cases:
            with self.subTest(permission_lines=permission_lines):
                with self.assertRaises(SkillRegistryError) as raised:
                    self.parse(source(permission_lines=permission_lines))
                self.assertEqual(expected, raised.exception.code)

        declarations = "permissions:\n" + "\n".join(
            "  - workspace.read" for _ in range(33)
        )
        with self.assertRaises(SkillRegistryError) as raised:
            self.parse(source(permission_lines=declarations))
        self.assertEqual(SkillFailureCode.INVALID_PERMISSION, raised.exception.code)

    def test_source_path_scope_and_raw_type_are_explicit(self) -> None:
        for path in ("/SKILL.md", "../SKILL.md", r"example\SKILL.md", "example/skill.md"):
            with self.subTest(path=path):
                with self.assertRaises(SkillRegistryError) as raised:
                    self.parse(source(), path)
                self.assertEqual(SkillFailureCode.INVALID_CONTRACT, raised.exception.code)
        with self.assertRaises(SkillRegistryError):
            parse_skill_source(
                "not bytes",  # type: ignore[arg-type]
                scope=SkillScope.REPOSITORY,
                source_relative_path="example/SKILL.md",
            )
        with self.assertRaises(SkillRegistryError):
            parse_skill_source(
                source(),
                scope="repository",  # type: ignore[arg-type]
                source_relative_path="example/SKILL.md",
            )

    def test_markdown_is_not_interpreted_or_rewritten(self) -> None:
        body = """# Skill

```python
exec('literal inert text')
```

<script>literal</script>
---
"""
        descriptor = self.parse(source(body=body))
        self.assertEqual(body, descriptor.markdown_content)
        self.assertEqual(
            hashlib.sha256(source(body=body)).hexdigest(),
            descriptor.source_content_sha256,
        )


if __name__ == "__main__":
    unittest.main()
