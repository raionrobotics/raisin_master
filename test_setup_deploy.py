"""What `raisin setup` still decides itself when it deploys installed packages.

The copy moved to `raisin_ota.runtime_prefix`. What a source build needs stays
in setup: a package with a checkout in src/ is built rather than deployed, and
each deployed package's generated headers are collected for that build.
"""

import inspect
import os
import sys
import tempfile
import unittest
import zipfile
from unittest.mock import patch
from pathlib import Path

import click

sys.path.insert(0, str(Path(__file__).parent))

from commands import globals as g  # noqa: E402
from commands import setup as cli_setup  # noqa: E402


class TestSetupDeploy(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.addCleanup(os.chdir, Path.cwd())
        os.chdir(self.root)
        for name, value in (
            ("vcpkg_dependencies", set()),
            ("os_type", "ubuntu"),
            ("os_version", "24.04"),
            ("architecture", "x86_64"),
            ("script_directory", str(self.root)),
            ("generated_dir", str(self.root / "generated")),
        ):
            self.addCleanup(setattr, g, name, getattr(g, name))
            setattr(g, name, value)
        self.ignored = set()
        patcher = patch.object(
            cli_setup, "get_repos_to_ignore", side_effect=lambda: self.ignored
        )
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_duplicate_packages_require_an_explicit_provider_before_copy(self):
        for repo in ("bundled", "standalone"):
            package = self.root / "src" / repo / "recorder"
            (package / "scripts").mkdir(parents=True)
            (package / "CMakeLists.txt").touch()
            (package / "scripts" / repo).touch()

        for roots in (["src/bundled", "src/standalone"], ["src/standalone", "src/bundled"]):
            with self.assertRaisesRegex(click.ClickException, "Duplicate CMake package 'recorder'"):
                cli_setup.find_project_directories(roots, "install")
            self.assertFalse((self.root / "install/scripts").exists())

        with (
            patch.object(cli_setup, "check_supported_architecture"),
            patch.object(cli_setup, "guard_src_repo_lfs_assets"),
            patch.object(cli_setup, "get_packages_to_ignore", return_value=[]),
            patch.object(cli_setup, "delete_directory") as delete,
            self.assertRaisesRegex(click.ClickException, "Duplicate CMake package"),
        ):
            cli_setup.setup()
        delete.assert_not_called()

        found = cli_setup.find_project_directories(
            ["src"], "install", packages_to_ignore=["bundled/recorder"]
        )
        self.assertEqual(found, [str(self.root / "src/standalone/recorder")])
        scripts = self.root / "install/scripts/recorder/scripts"
        self.assertEqual(list(scripts.iterdir()), [scripts / "standalone"])
        self.assertFalse(cli_setup.find_project_directories(["src"], "install", ["recorder"]))

    def test_different_folders_with_the_same_cmake_target_fail_before_cleanup(self):
        sample = "EE200_RT_Gimbal/firmware/GimbalHat/rpi_firmware_sample"
        plugin = "raisin_plugin/raisin_gimbal_plugin"
        for name in (sample, plugin):
            root = self.root / "src" / name
            root.mkdir(parents=True)
            (root / "CMakeLists.txt").write_text(
                'project("raisin_gimbal_plugin")\nadd_library(${PROJECT_NAME} SHARED a.cpp)\n'
            )
        with (
            patch.object(cli_setup, "check_supported_architecture"),
            patch.object(cli_setup, "guard_src_repo_lfs_assets"),
            patch.object(cli_setup, "get_packages_to_ignore", return_value=[]),
            patch.object(cli_setup, "delete_directory") as delete,
            self.assertRaisesRegex(click.ClickException, "raisin_gimbal_plugin"),
        ):
            cli_setup.setup()
        delete.assert_not_called()
        for keep, skip in ((sample, plugin), (plugin, sample)):
            found = cli_setup.find_project_directories(["src"], None, [skip])
            self.assertEqual(found, [str(self.root / "src" / keep)])

    def run_host_setup(self, ignored=(), targets=()):
        (self.root / "templates").mkdir(exist_ok=True)
        (self.root / "templates/CMakeLists.txt").write_text("@@SUB_PROJECT@@")
        (self.root / "templates/raisin_serialization_base.hpp").touch()
        with (
            patch.object(g, "build_pattern", []),
            patch.object(cli_setup, "get_packages_to_ignore", return_value=ignored),
            patch.object(cli_setup, "check_supported_architecture"),
            patch.object(cli_setup, "guard_src_repo_lfs_assets"),
            patch.object(cli_setup, "get_commit_hash", return_value=None),
            patch.object(cli_setup, "generate_vcpkg_json"),
            patch.object(click, "confirm", return_value=False),
        ):
            cli_setup.setup_command.main(args=list(targets), standalone_mode=False)
        return (self.root / "CMakeLists.txt").read_text()

    def test_dependency_guard_respects_the_excluded_gimbal_path(self):
        sample = "EE200_RT_Gimbal/firmware/GimbalHat/rpi_firmware_sample"
        production = "raisin_plugin/raisin_gimbal_plugin"
        for name in (sample, production, "raisin/raisin_parameter"):
            root = self.root / "src" / name
            root.mkdir(parents=True)
            (root / "CMakeLists.txt").write_text(
                "raisin_find_package(raisin_parameter REQUIRED)" if name == sample else ""
            )
        cmake = self.run_host_setup(ignored=[sample])
        self.assertNotIn(sample, cmake)
        self.assertIn(production, cmake)

        markers = [self.root / folder / "previous" for folder in ("generated", "install")]
        for marker in markers:
            marker.touch()
        with self.assertRaises(SystemExit):
            self.run_host_setup(ignored=[production])
        for marker in markers:
            self.assertTrue(marker.is_file())

    def test_only_built_plugins_override_the_binary_and_its_resources(self):
        plugin = "raisin_mcap_recorder_plugin"
        source = self.root / "src/raisin_plugin" / plugin
        (source / "config").mkdir(parents=True)
        (source / "config/settings").write_text("source")
        (source / "CMakeLists.txt").touch()
        for name in ("gui", "robot"):
            root = source.parent / name
            root.mkdir()
            (root / "CMakeLists.txt").write_text(
                f"raisin_find_package({plugin} REQUIRED)" if name == "robot" else ""
            )
        lib, exe = f"lib/lib{plugin}.so", f"bin/{plugin}_process"
        settings = f"config/{plugin}/config/settings"
        self.an_installed_package("raisin_mcap_recorder", {
            lib: "binary", exe: "binary", settings: "binary",
        })
        prefix = self.root / "install"
        (source.parent / "RAISIN_BUILD_TARGETS.yaml").write_text("desktop: [gui, optional_*]\n")
        self.assertNotIn(plugin, self.run_host_setup(targets=["desktop"]))
        self.assertNotIn(plugin, self.run_host_setup(targets=["gui"]))
        for path in (lib, exe, settings):
            self.assertEqual((prefix / path).read_text(), "binary")
        self.assertIn(plugin, self.run_host_setup(targets=["robot"]))
        self.assertEqual((prefix / settings).read_text(), "source")
        for path in (lib, exe):
            self.assertFalse((prefix / path).exists())

    def test_multiple_targets_include_packages_after_a_repository_name(self):
        for path in ("ui/gui", "network/ui", "network/client", "recorder/plugin"):
            root = self.root / "src" / path
            root.mkdir(parents=True)
            (root / "CMakeLists.txt").touch()
        cmake = self.run_host_setup(targets=["ui", "client"])
        self.assertIn("ui/gui", cmake)
        self.assertIn("network/client", cmake)
        self.assertNotIn("recorder/plugin", cmake)
        self.assertNotIn("network/ui", cmake)
        with self.assertRaisesRegex(click.ClickException, "typo"):
            self.run_host_setup(targets=["ui", "typo"])

    def test_pure_cmake_target_is_valid_without_a_host_project(self):
        root = self.root / "src/third_party/raisim"
        root.mkdir(parents=True)
        (root / "CMakeLists.txt").touch()
        (root.parent / "release.yaml").write_text("version: 1.0.0\npure_cmake: [raisim]\n")
        with patch.object(cli_setup, "build_pure_cmake_projects", return_value=["raisim"]) as build:
            self.assertNotIn("add_subdirectory", self.run_host_setup(targets=["raisim"]))
            self.assertEqual(build.call_args.kwargs["projects"][0][1], "raisim")

    def test_publish_checks_shared_headers_before_cleaning_outputs(self):
        from commands import publish

        target = self.root / "src/app"
        target.mkdir(parents=True)
        (target / "CMakeLists.txt").touch()
        header = "include/raisin_util/message.hpp"
        self.an_installed_package("raisin", {header: "RNINFO"})
        self.an_installed_package("raisin", {header: "RSINFO"}, build="debug")
        paths = publish._get_paths("app", "release")
        for key in ("build_dir", "install_dir"):
            paths[key].mkdir(parents=True)
            (paths[key] / "previous").touch()
        with (
            patch.object(cli_setup, "check_supported_architecture"),
            patch.object(cli_setup, "get_packages_to_ignore", return_value=[]),
            patch.object(cli_setup, "guard_src_repo_lfs_assets"),
            self.assertRaisesRegex(click.ClickException, "message.hpp"),
        ):
            publish._build_package("app", "release", paths)
        for key in ("build_dir", "install_dir"):
            self.assertTrue((paths[key] / "previous").is_file())

    def test_unknown_target_is_rejected_before_cleanup(self):
        with (
            patch.object(cli_setup, "delete_directory") as delete,
            self.assertRaisesRegex(click.ClickException, "missing_plugin"),
        ):
            self.run_host_setup(targets=["missing_plugin"])
        delete.assert_not_called()

    def test_incompatible_builds_are_rejected_before_cleaning_the_workspace(self):
        plugin = "raisin_mcap_recorder_plugin"
        header = f"include/{plugin}/plugin.hpp"
        self.an_installed_package("raisin_mcap_recorder", {
            f"lib/lib{plugin}.so": "release", header: "dedicated",
        })
        self.an_installed_package("raisin_plugin", {
            f"lib/lib{plugin}_debug_build.so": "debug", header: "bundle",
        }, build="debug")
        with (
            patch.object(cli_setup, "delete_directory") as delete,
            self.assertRaisesRegex(click.ClickException, plugin),
        ):
            self.run_host_setup()
        delete.assert_not_called()

    def an_installed_package(self, name, files, build="release"):
        d = (
            self.root / "release" / "install" / name
            / g.os_type / g.os_version / g.architecture / build
        )
        for relative, content in files.items():
            path = d / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")

    def a_src_checkout(self, name):
        (self.root / "src" / name).mkdir(parents=True)

    def test_source_recorder_keeps_the_rest_of_the_binary_bundle(self):
        plugin = "raisin_mcap_recorder_plugin"
        self.a_src_checkout("raisin_mcap_recorder")
        self.an_installed_package("raisin_plugin", {
            f"lib/lib{plugin}.so": "old",
            f"config/{plugin}/config/params.yaml": "old",
            "lib/libraisin_outbox_client.so": "keep",
            "lib/libraisin_mcap_recorder_protocol.so": "keep",
        })
        cli_setup.deploy_install_packages({plugin})
        prefix = self.root / "install"
        self.assertFalse((prefix / f"lib/lib{plugin}.so").exists())
        self.assertFalse((prefix / "config" / plugin).exists())
        self.assertTrue((prefix / "lib/libraisin_outbox_client.so").is_file())
        self.assertTrue((prefix / "lib/libraisin_mcap_recorder_protocol.so").is_file())

    def test_a_package_with_a_src_checkout_is_not_deployed(self):
        self.an_installed_package("raisin", {"lib/libraisin.so": "binary"})
        self.an_installed_package("raisin_gui", {"lib/libgui.so": "binary"})
        self.a_src_checkout("raisin_gui")

        cli_setup.deploy_install_packages()

        self.assertTrue((self.root / "install" / "lib" / "libraisin.so").exists())
        self.assertFalse((self.root / "install" / "lib" / "libgui.so").exists())

    def test_a_src_checkout_of_an_ignored_repo_does_not_stop_the_deploy(self):
        self.an_installed_package("raisin_gui", {"lib/libgui.so": "binary"})
        self.a_src_checkout("raisin_gui")
        self.ignored = {"raisin_gui"}

        cli_setup.deploy_install_packages()

        self.assertTrue((self.root / "install" / "lib" / "libgui.so").exists())

    def test_generated_headers_of_a_deployed_package_are_collected(self):
        self.an_installed_package(
            "raisin", {"generated/include/raisin/msg/pose.hpp": "header"}
        )

        cli_setup.deploy_install_packages()

        self.assertEqual(
            (self.root / "generated" / "include" / "raisin" / "msg" / "pose.hpp")
            .read_text(encoding="utf-8"),
            "header",
        )

    def test_a_copy_that_fails_stops_setup(self):
        # It used to print the error and carry on, leaving install/ without the
        # rest of the packages and setup reporting success.
        self.an_installed_package("raisin", {"lib/libraisin.so": "binary"})
        (self.root / "install").mkdir()
        (self.root / "install" / "lib").write_text("a file", encoding="utf-8")

        with self.assertRaises(OSError):
            cli_setup.deploy_install_packages()

    def test_package_publish_includes_interfaces_from_its_ignored_source_repo(self):
        self._check_published_interfaces()

    def test_nested_package_publish_uses_its_actual_source_repository(self):
        if "package_source_dir" not in inspect.signature(cli_setup.setup).parameters:
            self.skipTest("requires the generic nested-package publish path")
        self._check_published_interfaces(nested=True)

    def _check_published_interfaces(self, nested=False):
        repo_name = "interface_collection" if nested else "raisin_ros2_messages"
        source_repo = self.root / "src" / repo_name
        if nested:
            source_repo = source_repo / "raisin_ros2_messages"
        imu = source_repo / "messages" / "sensor_msgs" / "msg" / "Imu.msg"
        imu.parent.mkdir(parents=True)
        imu.write_text("float32 angular_velocity_x\n", encoding="utf-8")
        action = source_repo / "messages" / "sensor_msgs" / "action" / "Inspect.action"
        action.parent.mkdir(parents=True)
        action.write_text(
            "string frame\n---\nbool success\n---\nfloat32 progress\n",
            encoding="utf-8",
        )
        unrelated_repo = self.root / "src" / "ignored_dependency"
        unrelated = unrelated_repo / "messages" / "other_msgs" / "msg" / "MustNotShip.msg"
        unrelated.parent.mkdir(parents=True)
        unrelated.write_text("int32 value\n", encoding="utf-8")
        stale_temp = self.root / "temp" / "stale_action_package" / "msg" / "Stale.msg"
        stale_temp.parent.mkdir(parents=True)
        stale_temp.write_text("uint8 value\n", encoding="utf-8")

        stale_same_package = self.root / "temp" / "sensor_msgs" / "msg" / "OldActionGoal.msg"
        stale_same_package.parent.mkdir(parents=True, exist_ok=True)
        stale_same_package.write_text("uint8 stale\n", encoding="utf-8")

        templates = Path(__file__).parent / "templates"
        (self.root / "templates").mkdir()
        for name in (
            "ActionTemplate.hpp", "MessageTemplate.hpp", "ServiceTemplate.hpp",
            "raisin_serialization_base.hpp",
        ):
            (self.root / "templates" / name).write_bytes((templates / name).read_bytes())
        # The unrelated repo is active: package publishing must still scope
        # interfaces to the selected package's own source repository.
        self.ignored = {repo_name}
        (self.root / "configuration_setting.yaml").write_text(
            "user_type: devel\npackages_to_ignore: []\nrepos_to_ignore: []\n",
            encoding="utf-8",
        )

        with patch.object(cli_setup, "check_supported_architecture"), \
                patch.object(cli_setup, "guard_src_repo_lfs_assets"), \
                patch.object(cli_setup, "deploy_install_packages"), \
                patch.object(cli_setup, "guard_src_repo_release_yaml_dependencies"), \
                patch.object(cli_setup, "build_pure_cmake_projects", return_value=[]), \
                patch.object(cli_setup, "update_cmake_file"), \
                patch.object(cli_setup, "get_commit_hash", return_value=None), \
                patch.object(cli_setup, "collect_src_vcpkg_dependencies"), \
                patch.object(cli_setup, "generate_vcpkg_json"):
            projects = cli_setup.setup(
                package_name="raisin_ros2_messages", build_type="release",
                **({"package_source_dir": source_repo} if nested else {}),
            )

        packaged = (
            self.root / "release" / "install" / "raisin_ros2_messages" / "ubuntu"
            / "24.04" / "x86_64" / "release" / "messages" / "sensor_msgs" / "msg" / "Imu.msg"
        )
        self.assertEqual(packaged.read_text(encoding="utf-8"), "float32 angular_velocity_x\n")
        generated_action_msg = packaged.parents[0] / "InspectGoal.msg"
        self.assertEqual(
            generated_action_msg.read_text(encoding="utf-8"),
            "string frame",
        )
        self.assertEqual(projects, [])
        unrelated_output = packaged.parents[2] / "other_msgs" / "msg" / "MustNotShip.msg"
        self.assertFalse(unrelated_output.exists())

        from commands.publish import _create_archive

        # The public publish path creates its output directory before archiving.
        (self.root / "archives").mkdir()
        archive = _create_archive(
            "raisin_ros2_messages", "0.1.2", "release",
            {
                "install_dir": packaged.parents[3],
                "release_dir": self.root / "archives",
            },
        )
        with zipfile.ZipFile(archive) as published:
            self.assertIn("messages/sensor_msgs/msg/Imu.msg", published.namelist())
            self.assertIn("messages/sensor_msgs/msg/InspectGoal.msg", published.namelist())
            self.assertNotIn("messages/sensor_msgs/msg/OldActionGoal.msg", published.namelist())
            self.assertNotIn(
                "messages/other_msgs/msg/MustNotShip.msg", published.namelist()
            )
            self.assertNotIn(
                "messages/stale_action_package/msg/Stale.msg", published.namelist()
            )

    def test_package_publish_generates_headers_of_messages_it_uses_from_other_repos(self):
        # raisin_interfaces/AudioData uses std_msgs/Header from raisin_ros2_messages. Publishing
        # raisin builds its own sources, so the std_msgs header must be generated, while only
        # raisin's own definitions go into raisin's archive.
        ros2 = self.root / "src" / "raisin_ros2_messages" / "messages" / "std_msgs" / "msg" / "Header.msg"
        ros2.parent.mkdir(parents=True)
        ros2.write_text("string frame_id\n", encoding="utf-8")
        own = self.root / "src" / "raisin" / "raisin_interfaces" / "msg" / "AudioData.msg"
        own.parent.mkdir(parents=True)
        own.write_text("std_msgs/Header header\n", encoding="utf-8")
        templates = Path(__file__).parent / "templates"
        (self.root / "templates").mkdir()
        for name in (
            "ActionTemplate.hpp", "MessageTemplate.hpp", "ServiceTemplate.hpp",
            "raisin_serialization_base.hpp",
        ):
            (self.root / "templates" / name).write_bytes((templates / name).read_bytes())
        self.ignored = set()   # the integration workspace ignores no repository (EXCLUDED_REPOS)
        (self.root / "configuration_setting.yaml").write_text(
            "user_type: devel\npackages_to_ignore: []\nrepos_to_ignore: []\n",
            encoding="utf-8",
        )

        with patch.object(cli_setup, "check_supported_architecture"), \
                patch.object(cli_setup, "guard_src_repo_lfs_assets"), \
                patch.object(cli_setup, "deploy_install_packages"), \
                patch.object(cli_setup, "guard_src_repo_release_yaml_dependencies"), \
                patch.object(cli_setup, "build_pure_cmake_projects", return_value=[]), \
                patch.object(cli_setup, "update_cmake_file"), \
                patch.object(cli_setup, "get_commit_hash", return_value=None), \
                patch.object(cli_setup, "collect_src_vcpkg_dependencies"), \
                patch.object(cli_setup, "generate_vcpkg_json"):
            cli_setup.setup(package_name="raisin", build_type="release")

        generated = self.root / "generated" / "include"
        self.assertTrue((generated / "std_msgs" / "msg" / "header.hpp").is_file())
        self.assertTrue((generated / "raisin_interfaces" / "msg" / "audio_data.hpp").is_file())
        messages = (
            self.root / "release" / "install" / "raisin" / "ubuntu" / "24.04" / "x86_64"
            / "release" / "messages"
        )
        self.assertTrue((messages / "raisin_interfaces" / "msg" / "AudioData.msg").is_file())
        self.assertFalse((messages / "std_msgs").exists())

    def _publish_in_two_repo_workspace(self, package_name):
        """raisin_ros2_messages owns std_msgs; raisin owns raisin_interfaces, whose message uses
        std_msgs/Header and whose package also provides include/raisin_thread_pool."""
        header = self.root / "src" / "raisin_ros2_messages" / "messages" / "std_msgs" / "msg" / "Header.msg"
        header.parent.mkdir(parents=True)
        header.write_text("string frame_id\n", encoding="utf-8")
        interfaces = self.root / "src" / "raisin" / "raisin_interfaces"
        (interfaces / "msg").mkdir(parents=True)
        (interfaces / "msg" / "AudioData.msg").write_text("std_msgs/Header header\n", encoding="utf-8")
        provided = interfaces / "include" / "raisin_thread_pool" / "pool.hpp"
        provided.parent.mkdir(parents=True)
        provided.write_text("// provided by raisin_interfaces\n", encoding="utf-8")
        templates = Path(__file__).parent / "templates"
        (self.root / "templates").mkdir()
        for name in (
            "ActionTemplate.hpp", "MessageTemplate.hpp", "ServiceTemplate.hpp",
            "raisin_serialization_base.hpp",
        ):
            (self.root / "templates" / name).write_bytes((templates / name).read_bytes())
        (self.root / "configuration_setting.yaml").write_text(
            "user_type: devel\npackages_to_ignore: []\nrepos_to_ignore: []\n",
            encoding="utf-8",
        )
        with patch.object(cli_setup, "check_supported_architecture"), \
                patch.object(cli_setup, "guard_src_repo_lfs_assets"), \
                patch.object(cli_setup, "deploy_install_packages"), \
                patch.object(cli_setup, "guard_src_repo_release_yaml_dependencies"), \
                patch.object(cli_setup, "build_pure_cmake_projects", return_value=[]), \
                patch.object(cli_setup, "update_cmake_file") as cmake, \
                patch.object(cli_setup, "get_commit_hash", return_value=None), \
                patch.object(cli_setup, "collect_src_vcpkg_dependencies"), \
                patch.object(cli_setup, "generate_vcpkg_json"):
            cli_setup.setup(
                package_name=package_name, build_type="release",
                build_dir=str(self.root / "release" / "build" / package_name / "release"),
            )
        installed = (
            self.root / "release" / "install" / package_name / "ubuntu" / "24.04" / "x86_64"
            / "release" / "generated" / "include"
        )
        return installed, cmake

    @staticmethod
    def _tree(root):
        return sorted(p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file())

    def test_package_archive_carries_only_its_own_generated_headers(self):
        # The workspace generates every interface's header to build with, but another
        # repository's headers in this archive would change it whenever that repository moved.
        installed, cmake = self._publish_in_two_repo_workspace("raisin_ros2_messages")

        generated = self.root / "generated" / "include"
        self.assertTrue((generated / "raisin_interfaces" / "msg" / "audio_data.hpp").is_file())
        self.assertEqual(
            self._tree(installed),
            ["raisin_serialization_base.hpp", "std_msgs/msg/header.hpp"],
        )
        # CMake's install(DIRECTORY ...) of generated headers reads the same staged tree.
        cmake_installs = Path(cmake.call_args.kwargs["generated_install_dir"])
        self.assertEqual(self._tree(cmake_installs), self._tree(installed))

    def test_package_archive_carries_the_include_directories_its_interfaces_provide(self):
        installed, cmake = self._publish_in_two_repo_workspace("raisin")

        self.assertEqual(
            self._tree(installed),
            [
                "raisin_interfaces/msg/audio_data.hpp",
                "raisin_serialization_base.hpp",
                "raisin_thread_pool/pool.hpp",
            ],
        )
        cmake_installs = Path(cmake.call_args.kwargs["generated_install_dir"])
        self.assertEqual(self._tree(cmake_installs), self._tree(installed))
        self.assertTrue((self.root / "generated" / "include" / "std_msgs" / "msg" / "header.hpp").is_file())


if __name__ == "__main__":
    unittest.main()
