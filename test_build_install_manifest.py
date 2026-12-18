"""A source install into install/ is no longer the archive the manifest names."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from commands import build as cli_build
from commands import globals as g
from raisin_ota import runtime_prefix


class Stop(Exception):
    pass


class TestBuildInstallManifest(unittest.TestCase):
    def build(self, to_install):
        with tempfile.TemporaryDirectory() as tmp:
            manifest = Path(tmp) / "install" / runtime_prefix.RELEASE_MANIFEST
            manifest.parent.mkdir()
            manifest.write_text('{"state": "archive"}', encoding="utf-8")
            with (
                patch.object(g, "script_directory", tmp),
                patch.object(cli_build, "check_supported_architecture"),
                patch.object(cli_build, "cmake_definition_args", side_effect=Stop),
            ):
                with self.assertRaises(Stop):
                    cli_build.build_command(["release"], to_install=to_install)
            return manifest.exists()

    def test_installing_a_source_build_removes_the_manifest(self):
        self.assertFalse(self.build(to_install=True))

    def test_building_without_installing_keeps_the_manifest(self):
        self.assertTrue(self.build(to_install=False))


if __name__ == "__main__":
    unittest.main()
