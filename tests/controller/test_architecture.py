"""Границы зависимостей и локальные ресурсы после разделения контроллера."""

import ast
import importlib
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
CONTROLLER = ROOT / "controller"


class ArchitectureTest(unittest.TestCase):
    def modules(self):
        return {
            ".".join(path.relative_to(CONTROLLER).with_suffix("").parts): path
            for package in ("exam_controller", "exam_tui")
            for path in (CONTROLLER / package).rglob("*.py")
        }

    def test_dependency_graph_is_acyclic(self):
        modules = self.modules()
        graph = {name: set() for name in modules}
        for name, path in modules.items():
            for node in ast.walk(ast.parse(path.read_text())):
                if isinstance(node, ast.ImportFrom) and node.module:
                    if node.module in modules:
                        graph[name].add(node.module)
                    for alias in node.names:
                        dependency = node.module + "." + alias.name
                        if dependency in modules:
                            graph[name].add(dependency)
        seen = set()
        stack = []

        def visit(name):
            self.assertNotIn(name, stack, " -> ".join([*stack, name]))
            if name in seen:
                return
            stack.append(name)
            for dependency in graph[name]:
                visit(dependency)
            stack.pop()
            seen.add(name)

        for name in graph:
            visit(name)

    def test_contracts_and_storage_do_not_import_upper_layers(self):
        for name, path in self.modules().items():
            if not name.startswith(
                ("exam_controller.contracts.", "exam_controller.persistence.")
            ):
                continue
            for node in ast.walk(ast.parse(path.read_text())):
                if (
                    isinstance(node, ast.ImportFrom)
                    and node.module
                    and node.module.startswith("exam_controller")
                ):
                    self.assertTrue(
                        node.module.startswith(
                            (
                                "exam_controller.contracts",
                                "exam_controller.persistence",
                                "exam_controller.resources",
                            )
                        ),
                        (name, node.module),
                    )

    def test_tui_has_no_dependency_on_database_or_controller_implementation(self):
        for name, path in self.modules().items():
            if not name.startswith("exam_tui."):
                continue
            for node in ast.walk(ast.parse(path.read_text())):
                if isinstance(node, ast.ImportFrom) and node.module:
                    self.assertFalse(
                        node.module.startswith(
                            ("exam_controller", "sqlite3", "server")
                        ),
                        (name, node.module),
                    )

    def test_server_dependencies_import_without_tui(self):
        result = subprocess.run(
            [
                sys.executable,
                "-Es",
                "-c",
                "import sys; sys.path.insert(0,sys.argv[1]); "
                "from exam_controller.application.cli import main; "
                'assert not any(n.startswith(("textual", "rich", "exam_tui")) for n in sys.modules)',
                str(CONTROLLER),
            ],
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertEqual(0, result.returncode, result.stderr)

    def test_sql_and_html_resources_are_packaged_and_readable(self):
        from exam_controller.persistence.schema import SCHEMA
        from exam_controller.resources import read_resource

        self.assertIn("CREATE TABLE", SCHEMA)
        self.assertIn(
            "Готовность экзаменационных ПК",
            read_resource("presentation/templates/readiness.html"),
        )

    def test_domain_modules_import_independently(self):
        for name in self.modules():
            if name.startswith("exam_controller."):
                with self.subTest(module=name):
                    self.assertIsNotNone(importlib.import_module(name))
