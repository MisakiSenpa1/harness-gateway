from __future__ import annotations

import unittest

from harness_gateway.core.contracts import ToolBrokerError, ToolFailureCode
from harness_gateway.tools.session_runtime import SessionRuntimeRegistry


class SessionRuntimeRegistryTests(unittest.TestCase):
    def test_opaque_handle_is_task_bound_and_released_at_most_once(self) -> None:
        registry = SessionRuntimeRegistry()
        entry = registry.register(
            operation_task_id="00000000-0000-4000-8000-000000000901",
            root_invocation_id="00000000-0000-4000-8000-000000000902",
            raw_upstream_session_id="raw-upstream-session-secret",
        )
        self.assertNotEqual("raw-upstream-session-secret", entry.session_handle)
        self.assertEqual(
            "raw-upstream-session-secret",
            registry.resolve(
                entry.session_handle,
                "00000000-0000-4000-8000-000000000901",
            ),
        )
        with self.assertRaises(ToolBrokerError) as cross_task:
            registry.resolve(
                entry.session_handle,
                "00000000-0000-4000-8000-000000000903",
            )
        self.assertIs(ToolFailureCode.SESSION_INVALID, cross_task.exception.code)
        registry.release(
            entry.session_handle,
            "00000000-0000-4000-8000-000000000901",
        )
        with self.assertRaises(ToolBrokerError) as repeated:
            registry.release(
                entry.session_handle,
                "00000000-0000-4000-8000-000000000901",
            )
        self.assertIs(ToolFailureCode.SESSION_INVALID, repeated.exception.code)


if __name__ == "__main__":
    unittest.main()
