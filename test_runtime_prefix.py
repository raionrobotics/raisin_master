"""Tests for assembling the runtime prefix out of delivered packages.

    release/install/<pkg>/<os>/<os_version>/<arch>/<build_type>/   delivered
    install/                                                       what runs

The OTA agent calls `assemble`; `raisin setup` calls the pieces. The case that
motivated the module is `test_a_leftover_src_changes_nothing`: a robot with a
`src/` checkout failed its OTA install inside setup's source guard.
"""

import os
import stat
import sys
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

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


class TestDeployPackages(RuntimePrefixTestCase):
    def test_a_dedicated_library_only_replaces_the_same_build_variant(self):
        for plugin, owner, bundle, companion in (
            ("raisin_mcap_recorder_plugin", "raisin_mcap_recorder", "raisin_plugin",
             "raisin_mcap_recorder_plugin_process"),
            ("raisin_locomotion_eval_plugin", "raisin_eval_plugin", "raisin_test_plugin",
             "raisin_locomotion_eval_validate"),
        ):
            for build, fallback in (("debug", "release"), ("release", "debug")):
                def files(kind, provider):
                    stem = plugin + ("_debug_build" if kind == "debug" else "")
                    return dict.fromkeys([
                        f"lib/lib{stem}.so", f"lib/lib{stem}.dylib",
                        f"bin/{stem}.dll", f"lib/{stem}.lib",
                    ], provider)

                shared = {f"config/{plugin}/config/params.yaml": "same settings"}
                tool = {f"bin/{companion}": owner}
                main = self.a_delivered_package(owner, {
                    **files(build, owner), **shared, **tool,
                }, build)
                other = self.a_delivered_package(bundle, {
                    **files(fallback, bundle), **shared,
                }, fallback)
                for i, order in enumerate(((main, other), (other, main))):
                    dest = self.workspace / f"{plugin}-{build}-{i}"
                    with patch.object(runtime_prefix.glob, "glob", return_value=order):
                        runtime_prefix.deploy_packages(self.context, dest)
                    expected = {**files(build, owner), **files(fallback, bundle),
                                **shared, **tool}
                    for path, provider in expected.items():
                        self.assertEqual((dest / path).read_text(), provider)

    def test_different_core_logging_headers_are_rejected_in_either_copy_order(self):
        header = "include/raisin_util/message.hpp"
        old = self.a_delivered_package("raisin", {header: "RaiSim"}, "debug")
        current = self.a_delivered_package("raisin", {header: "RNINFO"})
        for order in ((old, current), (current, old)):
            with patch.object(runtime_prefix.glob, "glob", return_value=order):
                with self.assertRaisesRegex(ValueError, "message.hpp"):
                    runtime_prefix.deploy_packages(self.context, self.prefix)
                self.assertFalse(self.prefix.exists())
        (old / header).write_text("RNINFO")
        runtime_prefix.deploy_packages(self.context, self.prefix)
        self.assertEqual(self.read(header), "RNINFO")

    def test_mixed_builds_with_different_settings_preserve_the_live_prefix(self):
        plugin = "raisin_locomotion_eval_plugin"
        settings = f"config/{plugin}/config/params.yaml"
        self.a_delivered_package("raisin_eval_plugin", {
            f"lib/lib{plugin}.so": "release", settings: "vel_threshold_floor_lin: 0.20",
        })
        self.a_delivered_package("raisin_test_plugin", {
            f"lib/lib{plugin}_debug_build.so": "debug", settings: "vel_threshold_floor_lin: 0.05",
        }, "debug")
        self.prefix.mkdir()
        previous = self.prefix / "previous"
        previous.touch()
        with self.assertRaisesRegex(ValueError, plugin):
            runtime_prefix.assemble(self.context, self.home)
        self.assertEqual(list(self.prefix.iterdir()), [previous])

    def test_dedicated_plugin_owns_its_tree_in_either_copy_order(self):
        for plugin, owner, bundle in (
            ("raisin_mcap_recorder_plugin", "raisin_mcap_recorder", "raisin_plugin"),
            ("raisin_locomotion_eval_plugin", "raisin_eval_plugin", "raisin_test_plugin"),
        ):
            files = [f"lib/lib{plugin}.so", f"include/{plugin}/api.hpp",
                     f"config/{plugin}/config/params.yaml", f"scripts/{plugin}/tools.py"]
            main = self.a_delivered_package(owner, dict.fromkeys(files, "dedicated"))
            other = self.a_delivered_package(bundle, {
                **dict.fromkeys(files, "bundled"),
                f"scripts/{plugin}/obsolete.sh": "obsolete",
                f"lib/lib{plugin}_helper.so": "keep",
                "config/other/foo": "keep",
            })
            for i, order in enumerate(((main, other), (other, main))):
                dest = self.workspace / f"{plugin}-{i}"
                with patch.object(runtime_prefix.glob, "glob", return_value=order):
                    runtime_prefix.deploy_packages(self.context, dest)
                for file in files:
                    self.assertEqual((dest / file).read_text(), "dedicated")
                self.assertFalse((dest / "scripts" / plugin / "obsolete.sh").exists())
                self.assertEqual((dest / f"lib/lib{plugin}_helper.so").read_text(), "keep")
                self.assertEqual((dest / "config/other/foo").read_text(), "keep")

    def test_absent_or_skipped_owner_does_not_hide_a_bundled_plugin(self):
        lib = "lib/libraisin_mcap_recorder_plugin.so"
        self.a_delivered_package("raisin_plugin", {lib: "bundled"})
        runtime_prefix.deploy_packages(self.context, self.prefix)
        self.assertEqual(self.read(lib), "bundled")
        self.a_delivered_package("raisin_mcap_recorder", {lib: "dedicated"})
        dest = self.workspace / "skipped"
        runtime_prefix.deploy_packages(self.context, dest, skip={"raisin_mcap_recorder"})
        self.assertEqual((dest / lib).read_text(), "bundled")

    def test_older_evaluation_package_without_the_plugin_keeps_the_test_version(self):
        plugin = "raisin_locomotion_eval_plugin"
        lib = f"lib/lib{plugin}.so"
        config = f"config/{plugin}/config/params.yaml"
        self.a_delivered_package("raisin_test_plugin", {lib: "test", config: "test"})
        self.a_delivered_package("raisin_eval_plugin", {
            config: "old", "lib/libraisin_eval_core.so": "keep",
        })
        runtime_prefix.deploy_packages(self.context, self.prefix)
        self.assertEqual(self.read(lib), "test")
        self.assertEqual(self.read(config), "test")
        self.assertEqual(self.read("lib/libraisin_eval_core.so"), "keep")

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
