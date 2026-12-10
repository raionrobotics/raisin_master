"""Tests for assembling the runtime prefix out of delivered packages.

    release/install/<pkg>/<os>/<os_version>/<arch>/<build_type>/   delivered
    install/                                                       what runs

The OTA agent calls `assemble`; `raisin setup` calls the pieces. The case that
motivated the module is `test_a_leftover_src_changes_nothing`: a robot with a
`src/` checkout failed its OTA install inside setup's source guard.
"""

import json
import os
import shutil
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).parent))

from raisin_ota import runtime_prefix  # noqa: E402
from raisin_ota.client import OtaContext  # noqa: E402


class RuntimePrefixTestCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.workspace = Path(self._tmp.name) / "raisin_ws"
        self.home = Path(self._tmp.name) / "home"
        self.workspace.mkdir()
        self.home.mkdir()
        self.context = OtaContext(
            workspace=self.workspace,
            os_type="ubuntu",
            os_version="24.04",
            architecture="arm64",
        )
        self.prefix = self.workspace / "install"

    def a_delivered_package(self, name, files, build_type="release", platform=None):
        os_type, os_version, arch = platform or ("ubuntu", "24.04", "arm64")
        root = (
            self.workspace / "release" / "install" / name
            / os_type / os_version / arch / build_type
        )
        for relative, content in files.items():
            path = root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
        return root

    def a_device_resource(self, name, files):
        root = self.home / ".raisin" / name / "resource"
        for relative, content in files.items():
            path = root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")

    def read(self, relative):
        return (self.prefix / relative).read_text(encoding="utf-8")


def archive_metadata(name="raisin-robot-nightly", version="1.0.351", archive_id="a1"):
    return json.dumps({
        "source": "archive",
        "archiveName": name,
        "archiveVersion": version,
        "archiveId": archive_id,
    })


class TestReleaseManifest(RuntimePrefixTestCase):
    def manifest(self):
        return json.loads(self.read(runtime_prefix.RELEASE_MANIFEST))

    def test_packages_from_one_archive_name_it(self):
        self.a_delivered_package("raisin", {"ota-install.json": archive_metadata()})
        self.a_delivered_package("raisin_gui", {"ota-install.json": archive_metadata()})

        runtime_prefix.deploy_packages(self.context, self.prefix)

        self.assertEqual(self.manifest(), {
            "state": "archive",
            "archiveName": "raisin-robot-nightly",
            "archiveVersion": "1.0.351",
            "archiveId": "a1",
        })

    def test_packages_from_two_archives_are_mixed(self):
        self.a_delivered_package("raisin", {"ota-install.json": archive_metadata()})
        self.a_delivered_package(
            "raisin_gui", {"ota-install.json": archive_metadata(version="1.0.199", archive_id="b2")}
        )

        runtime_prefix.deploy_packages(self.context, self.prefix)

        self.assertEqual(self.manifest()["state"], "mixed")
        self.assertIsNone(self.manifest()["archiveVersion"])

    def test_a_package_without_archive_metadata_makes_it_mixed(self):
        self.a_delivered_package("raisin", {"ota-install.json": archive_metadata()})
        self.a_delivered_package("raisin_gui", {"bin/raisin_gui": "gui"})

        runtime_prefix.deploy_packages(self.context, self.prefix)

        self.assertEqual(self.manifest()["state"], "mixed")

    def test_skipped_repositories_mark_a_source_overlay_of_the_archive(self):
        self.a_delivered_package("raisin", {"ota-install.json": archive_metadata()})
        self.a_delivered_package("raisin_gui", {"ota-install.json": archive_metadata()})

        runtime_prefix.deploy_packages(self.context, self.prefix, skip={"raisin_gui"})

        self.assertEqual(self.manifest()["state"], "source_overlay")
        self.assertEqual(self.manifest()["archiveVersion"], "1.0.351")

    def an_old_manifest(self):
        self.prefix.mkdir(parents=True, exist_ok=True)
        (self.prefix / runtime_prefix.RELEASE_MANIFEST).write_text('{"state": "archive"}')

    def test_a_failed_copy_leaves_no_manifest(self):
        self.an_old_manifest()
        self.a_delivered_package("raisin", {"ota-install.json": archive_metadata()})
        self.a_delivered_package("raisin_gui", {"ota-install.json": archive_metadata()})
        copytree = shutil.copytree
        calls = []

        def copy_then_fail(*args, **kwargs):
            calls.append(args)
            if len(calls) == 2:
                raise OSError("disk full")
            return copytree(*args, **kwargs)

        with mock.patch.object(runtime_prefix.shutil, "copytree", copy_then_fail):
            with self.assertRaises(OSError):
                runtime_prefix.deploy_packages(self.context, self.prefix)

        self.assertFalse((self.prefix / runtime_prefix.RELEASE_MANIFEST).exists())

    def test_an_assembly_built_only_from_source_removes_the_old_manifest(self):
        self.an_old_manifest()
        self.a_delivered_package("raisin", {"ota-install.json": archive_metadata()})

        runtime_prefix.deploy_packages(self.context, self.prefix, skip={"raisin"})

        self.assertFalse((self.prefix / runtime_prefix.RELEASE_MANIFEST).exists())

    def test_source_builds_to_come_mark_a_source_overlay(self):
        self.a_delivered_package("raisin", {"ota-install.json": archive_metadata()})

        runtime_prefix.deploy_packages(self.context, self.prefix, source_overlay=True)

        self.assertEqual(self.manifest()["state"], "source_overlay")

    def test_a_source_build_over_nothing_delivered_removes_the_old_manifest(self):
        self.an_old_manifest()

        runtime_prefix.deploy_packages(self.context, self.prefix, source_overlay=True)

        self.assertFalse((self.prefix / runtime_prefix.RELEASE_MANIFEST).exists())

    def test_a_call_that_changes_nothing_keeps_the_manifest(self):
        self.an_old_manifest()

        runtime_prefix.deploy_packages(self.context, self.prefix)

        self.assertEqual(self.manifest()["state"], "archive")

    def test_a_manifest_a_package_shipped_is_replaced_by_the_assembled_one(self):
        self.a_delivered_package("raisin", {
            "ota-install.json": archive_metadata(),
            runtime_prefix.RELEASE_MANIFEST: '{"state": "archive", "archiveVersion": "9"}',
        })

        runtime_prefix.deploy_packages(self.context, self.prefix)

        manifest = json.loads((self.prefix / runtime_prefix.RELEASE_MANIFEST).read_text())
        self.assertNotEqual(manifest.get("archiveVersion"), "9")

    def test_a_failed_manifest_write_removes_a_manifest_a_package_shipped(self):
        self.a_delivered_package("raisin", {
            "ota-install.json": archive_metadata(),
            runtime_prefix.RELEASE_MANIFEST: '{"state": "archive", "archiveVersion": "9"}',
        })

        with mock.patch.object(runtime_prefix.os, "replace", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                runtime_prefix.deploy_packages(self.context, self.prefix)

        self.assertEqual(sorted(p.name for p in self.prefix.glob(runtime_prefix.RELEASE_MANIFEST + "*")), [])

    def test_a_failed_copy_removes_a_manifest_a_package_shipped(self):
        self.a_delivered_package("raisin", {
            "ota-install.json": archive_metadata(),
            runtime_prefix.RELEASE_MANIFEST: '{"state": "archive", "archiveVersion": "9"}',
        })
        copytree = shutil.copytree

        def copy_then_fail(*args, **kwargs):
            copytree(*args, **kwargs)
            raise OSError("disk full")

        with mock.patch.object(runtime_prefix.shutil, "copytree", copy_then_fail):
            with self.assertRaises(OSError):
                runtime_prefix.deploy_packages(self.context, self.prefix)

        self.assertFalse((self.prefix / runtime_prefix.RELEASE_MANIFEST).exists())

    def test_an_identity_that_is_not_a_string_is_mixed(self):
        self.a_delivered_package("raisin", {"ota-install.json": archive_metadata(version=351)})

        runtime_prefix.deploy_packages(self.context, self.prefix)

        self.assertEqual(self.manifest()["state"], "mixed")

    def test_only_the_manifest_is_left_at_the_top(self):
        self.a_delivered_package("raisin", {"ota-install.json": archive_metadata()})

        runtime_prefix.deploy_packages(self.context, self.prefix)

        self.assertEqual(list(self.prefix.glob(runtime_prefix.RELEASE_MANIFEST + "*")),
                         [self.prefix / runtime_prefix.RELEASE_MANIFEST])


class TestDeployPackages(RuntimePrefixTestCase):
    def test_every_package_for_this_platform_is_merged_into_the_prefix(self):
        self.a_delivered_package("raisin", {"lib/libraisin.so": "raisin"})
        self.a_delivered_package(
            "raisin_third_party_common", {"lib/libimgui.so": "imgui"}
        )

        runtime_prefix.deploy_packages(self.context, self.prefix)

        self.assertEqual(self.read("lib/libraisin.so"), "raisin")
        self.assertEqual(self.read("lib/libimgui.so"), "imgui")

    def test_build_types_of_one_package_are_merged(self):
        self.a_delivered_package("raisin", {"lib/a.so": "r"}, build_type="release")
        self.a_delivered_package("raisin", {"lib/b.so": "d"}, build_type="debug")

        runtime_prefix.deploy_packages(self.context, self.prefix)

        self.assertEqual(self.read("lib/a.so"), "r")
        self.assertEqual(self.read("lib/b.so"), "d")

    def test_a_package_for_another_platform_is_left_out(self):
        self.a_delivered_package(
            "raisin", {"lib/x86.so": "x"}, platform=("ubuntu", "24.04", "x86_64")
        )

        deployed = runtime_prefix.deploy_packages(self.context, self.prefix)

        self.assertEqual(deployed, [])
        self.assertFalse((self.prefix / "lib" / "x86.so").exists())

    def test_a_skipped_package_is_left_out(self):
        self.a_delivered_package("raisin", {"lib/libraisin.so": "raisin"})
        self.a_delivered_package("raisin_gui", {"lib/libgui.so": "gui"})

        runtime_prefix.deploy_packages(self.context, self.prefix, skip={"raisin_gui"})

        self.assertTrue((self.prefix / "lib" / "libraisin.so").exists())
        self.assertFalse((self.prefix / "lib" / "libgui.so").exists())

    def test_the_copied_package_directories_are_returned(self):
        root = self.a_delivered_package("raisin", {"lib/libraisin.so": "raisin"})

        deployed = runtime_prefix.deploy_packages(self.context, self.prefix)

        self.assertEqual(deployed, [root])

    def test_everything_under_bin_is_made_executable(self):
        self.a_delivered_package("raisin", {"bin/raisin_node": "#!/bin/sh\n"})

        runtime_prefix.deploy_packages(self.context, self.prefix)

        mode = (self.prefix / "bin" / "raisin_node").stat().st_mode
        self.assertTrue(mode & stat.S_IXUSR)

    def test_a_copy_that_fails_raises_instead_of_reporting_a_partial_prefix(self):
        # `lib` as a file where the package has a directory: the copy cannot
        # proceed, and a prefix without the package must not look deployed.
        self.a_delivered_package("raisin", {"lib/libraisin.so": "raisin"})
        self.prefix.mkdir()
        (self.prefix / "lib").write_text("not a directory", encoding="utf-8")

        with self.assertRaises(OSError):
            runtime_prefix.deploy_packages(self.context, self.prefix)


class TestMakeScriptsExecutable(RuntimePrefixTestCase):
    def test_shell_scripts_under_scripts_are_made_executable(self):
        script = self.prefix / "scripts" / "raisin" / "scripts" / "start.sh"
        script.parent.mkdir(parents=True)
        script.write_text("#!/bin/sh\n", encoding="utf-8")
        script.chmod(0o644)

        runtime_prefix.make_scripts_executable(self.prefix)

        self.assertTrue(script.stat().st_mode & stat.S_IXUSR)

    def test_a_prefix_without_scripts_is_fine(self):
        self.prefix.mkdir()

        runtime_prefix.make_scripts_executable(self.prefix)


class TestCopyDeviceResources(RuntimePrefixTestCase):
    def test_the_device_resource_replaces_the_package_default(self):
        self.prefix.mkdir()
        default = self.prefix / "resource" / "raibo2" / "resource" / "params.yaml"
        default.parent.mkdir(parents=True)
        default.write_text("from the package", encoding="utf-8")
        self.a_device_resource("raibo2", {"params.yaml": "for this device"})

        runtime_prefix.copy_device_resources(self.prefix, self.home)

        self.assertEqual(default.read_text(encoding="utf-8"), "for this device")

    def test_resources_are_read_from_the_home_passed_in(self):
        # The agent's HOME is not the workspace owner's; the caller decides.
        self.a_device_resource("raibo2", {"calibration/imu.yaml": "imu"})

        runtime_prefix.copy_device_resources(self.prefix, self.home)

        self.assertEqual(
            self.read("resource/raibo2/resource/calibration/imu.yaml"), "imu"
        )

    def test_a_file_is_copied_for_a_package_that_ships_no_resource(self):
        # The destination does not exist yet; a folder made it, a file did not.
        self.a_device_resource("joy", {"params.yaml": "for this device"})

        runtime_prefix.copy_device_resources(self.prefix, self.home)

        self.assertEqual(
            self.read("resource/joy/resource/params.yaml"), "for this device"
        )

    def test_a_resource_folder_inside_an_override_is_not_a_package(self):
        # ~/.raisin/<pkg>/resource/<path>: only the first level names a package.
        self.a_device_resource("raibo2", {"mesh/resource/a.stl": "mesh"})

        runtime_prefix.copy_device_resources(self.prefix, self.home)

        self.assertEqual(
            self.read("resource/raibo2/resource/mesh/resource/a.stl"), "mesh"
        )
        self.assertFalse((self.prefix / "resource" / "mesh").exists())

    def test_a_resource_folder_deeper_than_a_package_is_not_read(self):
        nested = self.home / ".raisin" / "backup" / "raibo2" / "resource"
        nested.mkdir(parents=True)
        (nested / "params.yaml").write_text("old", encoding="utf-8")

        runtime_prefix.copy_device_resources(self.prefix, self.home)

        self.assertFalse((self.prefix / "resource" / "raibo2").exists())


class TestAssemble(RuntimePrefixTestCase):
    def test_a_leftover_src_changes_nothing(self):
        # A controller with a leftover src/: a checkout of a repository the
        # archive also delivers, with a package that has moved elsewhere since.
        self.a_delivered_package(
            "raisin_third_party_common", {"lib/libimgui.so": "delivered"}
        )
        self.a_delivered_package("raisin", {"lib/libraisin.so": "delivered"})
        src = self.workspace / "src"
        (src / "raisin_third_party_gui" / "imgui").mkdir(parents=True)
        (src / "raisin_third_party_gui" / "imgui" / "CMakeLists.txt").write_text(
            "project(imgui)\n", encoding="utf-8"
        )
        (src / "raisin" / "resource").mkdir(parents=True)
        (src / "raisin" / "resource" / "from_src.yaml").write_text(
            "src", encoding="utf-8"
        )

        runtime_prefix.assemble(self.context, self.home)

        self.assertEqual(self.read("lib/libimgui.so"), "delivered")
        self.assertEqual(self.read("lib/libraisin.so"), "delivered")
        self.assertEqual(
            [p for p in self.prefix.rglob("*") if "from_src" in p.name], []
        )

    def test_a_failure_after_the_copy_leaves_no_manifest(self):
        self.a_delivered_package("raisin", {"ota-install.json": archive_metadata()})

        with mock.patch.object(
            runtime_prefix, "copy_device_resources", side_effect=OSError("disk full")
        ):
            with self.assertRaises(OSError):
                runtime_prefix.assemble(self.context, self.home)

        self.assertFalse((self.prefix / runtime_prefix.RELEASE_MANIFEST).exists())

    def test_the_prefix_starts_empty(self):
        self.a_delivered_package("raisin", {"lib/libraisin.so": "new"})
        stale = self.prefix / "lib" / "libremoved.so"
        stale.parent.mkdir(parents=True)
        stale.write_text("from the previous version", encoding="utf-8")

        runtime_prefix.assemble(self.context, self.home)

        self.assertFalse(stale.exists())
        self.assertEqual(self.read("lib/libraisin.so"), "new")

    def test_scripts_and_device_resources_are_in_place(self):
        self.a_delivered_package(
            "raisin",
            {
                "scripts/raisin/scripts/start.sh": "#!/bin/sh\n",
                "resource/raibo2/resource/params.yaml": "default",
            },
        )
        self.a_device_resource("raibo2", {"params.yaml": "device"})

        runtime_prefix.assemble(self.context, self.home)

        script = self.prefix / "scripts" / "raisin" / "scripts" / "start.sh"
        self.assertTrue(script.stat().st_mode & stat.S_IXUSR)
        self.assertEqual(self.read("resource/raibo2/resource/params.yaml"), "device")

    def test_the_workspace_generated_tree_is_not_touched(self):
        # Generated headers are a compiler's concern; a robot runs without them.
        generated = self.workspace / "generated" / "include" / "kept.hpp"
        generated.parent.mkdir(parents=True)
        generated.write_text("kept", encoding="utf-8")

        runtime_prefix.assemble(self.context, self.home)

        self.assertEqual(generated.read_text(encoding="utf-8"), "kept")

    def test_nothing_delivered_leaves_an_empty_prefix(self):
        deployed = runtime_prefix.assemble(self.context, self.home)

        self.assertEqual(deployed, [])
        self.assertEqual(os.listdir(self.prefix), [])


if __name__ == "__main__":
    unittest.main()
