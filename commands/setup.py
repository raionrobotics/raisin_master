"""
Setup command for RAISIN.

Generates message/service headers and configures CMakeLists.txt.
"""

import os
import re
import fnmatch
import sys
import glob
import json
import yaml
import shutil
import hashlib
import platform
import subprocess
import click
from pathlib import Path
from collections import defaultdict
from typing import List, Dict, Set, Optional, Union

from commands.repo_dependency_check import guard_src_repo_release_yaml_dependencies
from commands.sdk_target_config import TargetConfig, TargetConfigError
from commands.git_commands import find_repos_with_lfs_pointers
from raisin_ota import runtime_prefix
from raisin_ota.client import OtaContext

# Import globals, constants, and utilities
from commands import globals as g
from commands.constants import TYPE_MAPPING, STRING_TYPES
from commands.utils import (
    load_configuration,
    delete_directory,
    get_repo_name_from_path,
    check_supported_architecture,
    is_qemu_emulated,
    get_build_jobs,
    get_default_portable_march,
)


def _resolve_vcpkg_cache_dir(env_var_name, default_path):
    env_value = os.environ.get(env_var_name)
    if not env_value and env_var_name.startswith("RAISIN_"):
        env_value = os.environ.get(env_var_name.replace("RAISIN_", "VCPKG_"))
    path = Path(env_value) if env_value else Path(default_path)
    path.mkdir(parents=True, exist_ok=True)
    return path


# ============================================================================
# Pure CMake Build Cache
# ============================================================================

PURE_CMAKE_CACHE_FILE = ".cache/pure_cmake_build_cache.json"

# Populated by deploy_target_interfaces(); read back by the SDK packager to
# record the provenance of the shipped IDL.
TARGET_INTERFACE_SOURCES: Dict[str, Dict[str, str]] = {}


def _compute_source_hash(source_dir: Path) -> str:
    """Compute hash of all source files in directory based on file names and content.

    Hidden files and hidden directories (.git, download caches such as raisim/.download) are
    not sources: they are left out, and hidden directories are not walked at all.
    """
    filepaths = []
    for root, dirs, files in os.walk(source_dir):
        dirs[:] = [d for d in dirs if not d.startswith(".")]
        filepaths.extend(Path(root) / name for name in files if not name.startswith("."))
    hasher = hashlib.sha256()
    for filepath in sorted(filepaths):
        if filepath.is_file():  # skips broken symlinks and other non-regular files
            hasher.update(str(filepath.relative_to(source_dir)).encode())
            hasher.update(filepath.read_bytes())
    return hasher.hexdigest()


def _load_build_cache() -> dict:
    """Load the pure CMake build cache from disk."""
    cache_path = Path(g.script_directory) / PURE_CMAKE_CACHE_FILE
    if cache_path.exists():
        try:
            return json.loads(cache_path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, IOError):
            return {}
    return {}


def _save_build_cache(cache: dict):
    """Save the pure CMake build cache to disk."""
    cache_path = Path(g.script_directory) / PURE_CMAKE_CACHE_FILE
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    cache_path.write_text(json.dumps(cache, indent=2), encoding="utf-8")


def _has_project_cmake_config(install_prefix: Path, project_name: str) -> bool:
    """
    Check whether the install prefix contains a CMake package config for a project.
    """
    expected = {
        f"{project_name}config.cmake",
        f"{project_name}-config.cmake",
    }
    expected = {name.lower() for name in expected}
    for path in install_prefix.rglob("*.cmake"):
        if path.is_file() and path.name.lower() in expected:
            return True
    return False


def _build_single_cmake_project(
    source_dir: Path,
    build_dir: Path,
    cmake_build_type: str,
    install_prefix: Path,
    vcpkg_parent: Path,
    vcpkg_installed: Path,
    extra_cmake_args: list = None,
    raisin_march: Optional[str] = None,
) -> None:
    """Build a single CMake project - unified Windows/Unix implementation."""
    build_dir.mkdir(parents=True, exist_ok=True)
    normalized_extra_cmake_args = [str(arg) for arg in (extra_cmake_args or [])]

    # Common CMake arguments
    cmake_args = [
        "cmake",
        "-S",
        str(source_dir),
        "-B",
        str(build_dir),
        f"-DCMAKE_BUILD_TYPE={cmake_build_type}",
        f"-DCMAKE_INSTALL_PREFIX={install_prefix}",
        f"-DVCPKG_PARENT_DIR={vcpkg_parent}",
        f"-DVCPKG_INSTALLED_DIR={vcpkg_installed}",
        "-DBUILD_SHARED_LIBS=ON",
    ]

    if raisin_march:
        cmake_args.append(f"-DRAISIN_MARCH={raisin_march}")

    if normalized_extra_cmake_args:
        cmake_args.extend(normalized_extra_cmake_args)

    print(f"  [cmake] {' '.join(str(a) for a in cmake_args)}")

    is_windows = platform.system().lower() == "windows"

    # Limit vcpkg concurrency (vcpkg installs during configure phase)
    # Under QEMU, use -j1 for vcpkg to avoid random segfaults in emulated compilation
    core_count = get_build_jobs()
    vcpkg_jobs = 1 if is_qemu_emulated() else core_count
    env = {**os.environ, "VCPKG_MAX_CONCURRENCY": str(vcpkg_jobs)}

    if is_windows:
        cmake_args.append(
            f"-DCMAKE_TOOLCHAIN_FILE={Path(g.script_directory) / 'vcpkg/scripts/buildsystems/vcpkg.cmake'}"
        )
        env.update(g.developer_env or {})
        if g.ninja_path:
            cmake_args.extend(["-G", "Ninja", f"-DCMAKE_MAKE_PROGRAM={g.ninja_path}"])
        elif shutil.which("ninja"):
            cmake_args.extend(["-G", "Ninja"])
    else:
        cmake_args.extend(["-G", "Ninja"])

    # Under QEMU, retry on failure since random segfaults are expected
    max_attempts = 3 if is_qemu_emulated() else 1

    # Configure (vcpkg port builds happen here)
    for attempt in range(1, max_attempts + 1):
        try:
            subprocess.run(cmake_args, check=True, text=True, env=env)
            break
        except subprocess.CalledProcessError:
            if attempt < max_attempts:
                print(
                    f"  ⚠️  Configure failed (attempt {attempt}/{max_attempts}), retrying (QEMU segfault likely)..."
                )
            else:
                raise

    # Build
    build_cmd = ["cmake", "--build", str(build_dir), "--config", cmake_build_type]
    if is_windows:
        build_cmd.append("--parallel")
        subprocess.run(build_cmd, check=True, text=True, env=env)
    else:
        build_cmd.extend(["--target", "install", "--", f"-j{core_count}"])
        for attempt in range(1, max_attempts + 1):
            try:
                subprocess.run(build_cmd, check=True, text=True, env=env)
                break
            except subprocess.CalledProcessError:
                if attempt < max_attempts:
                    print(
                        f"  ⚠️  Build failed (attempt {attempt}/{max_attempts}), retrying (QEMU segfault likely)..."
                    )
                else:
                    raise
        return  # Unix already installed via --target install

    # Install (Windows only - Unix uses --target install above)
    install_cmd = ["cmake", "--install", str(build_dir), "--config", cmake_build_type]
    subprocess.run(install_cmd, check=True, text=True, env=env)


# ============================================================================
# Click CLI Command
# ============================================================================


@click.command()
@click.option(
    "--test",
    is_flag=True,
    help="Enable building unit tests for this setup run",
)
@click.argument("targets", nargs=-1)
def setup_command(test, targets):
    """
    Generate interface files (.msg, .srv, .action) and configure CMake.

    \b
    Examples:
        raisin setup                        # Build all packages
        raisin setup raisin_network         # Build specific package
        raisin setup raibo_controller gui   # Build multiple packages

    Note: Run 'sudo bash install_dependencies.sh' to install package dependencies.
    """
    targets = list(targets)
    process_build_targets(targets)

    if not g.build_pattern:
        click.echo("🛠️  building all patterns")
    else:
        click.echo(f"🛠️  building the following targets: {g.build_pattern}")

    setup(build_test_enabled=test)


def process_build_targets(targets):
    """
    Process build targets and update global build_pattern.

    Args:
        targets: List of target names or paths

    This function parses RAISIN_BUILD_TARGETS.yaml files and updates g.build_pattern
    based on the requested targets.
    """
    script_directory = g.script_directory
    repos_to_ignore = set(get_repos_to_ignore())

    # Check if targets specify a directory path
    if len(targets) > 1 and (Path(script_directory) / "src" / targets[0]).exists():
        repo_name = get_repo_name_from_path(Path(script_directory) / "src" / targets[0])
        if repo_name and repo_name in repos_to_ignore:
            click.echo(
                f"⚠️  Repository '{repo_name}' is configured to be ignored. Skipping."
            )
            g.build_pattern = []
            return

        g.build_pattern = [
            name
            for name in os.listdir(Path(script_directory) / "src" / targets[0])
            if os.path.isdir(
                os.path.join(Path(script_directory) / "src" / targets[0], name)
            )
        ]
    else:
        all_build_maps = {}
        yaml_search_path = os.path.join(
            script_directory, "src", "**", "RAISIN_BUILD_TARGETS.yaml"
        )

        for filepath in glob.glob(yaml_search_path, recursive=True):
            repo_name = get_repo_name_from_path(filepath)
            if repo_name and repo_name in repos_to_ignore:
                continue

            with open(filepath, "r") as f:
                try:
                    yaml_content = yaml.safe_load(f)
                    if yaml_content:
                        all_build_maps.update(yaml_content)
                except yaml.YAMLError as e:
                    click.echo(
                        f"Warning: Could not parse YAML file {filepath}. Error: {e}",
                        err=True,
                    )

        # Collect build patterns based on the input targets
        found_patterns = []
        for target in targets:
            patterns_for_target = all_build_maps.get(target, [])
            found_patterns.extend(patterns_for_target)

        g.build_pattern = found_patterns


def interface_package(definition):
    """The interface package a definition belongs to: <package>/<msg|srv|action>/<Name>.<kind>."""
    return Path(definition).parent.parent.name


def install_interface_definitions(definitions, install_dir):
    """Copy each definition to <install_dir>/messages/<package>/<msg|srv|action>/."""
    for definition in definitions:
        path = Path(definition)
        destination = Path(install_dir) / "messages" / interface_package(path) / path.suffix[1:]
        destination.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, destination)


def stage_own_generated_headers(generated_dir, definitions, own_source, staging_dir):
    """Copy into <staging_dir>/include the generated headers a published package ships.

    A package publish generates headers for every interface in the workspace, because its own
    messages include other repositories' (std_msgs, ...). Those headers are for building it;
    they belong to the packages that define them. The archive carries only what comes from
    the published package's own source: the headers of its interface packages, the include/
    directories those packages provide, and the files every archive has at the top
    (raisin_serialization_base.hpp).
    """
    generated_include = Path(generated_dir) / "include"
    staging_include = Path(staging_dir) / "include"
    delete_directory(staging_dir)
    staging_include.mkdir(parents=True)
    if not generated_include.is_dir():
        return
    names = {interface_package(definition) for definition in definitions}
    for definition in definitions:
        package_root = Path(definition).parent.parent
        if not package_root.resolve().is_relative_to(own_source):
            continue
        provided = package_root / "include"
        if provided.is_dir() and any((package_root / kind).is_dir() for kind in ("msg", "srv")):
            names.update(child.name for child in provided.iterdir())
    for entry in sorted(generated_include.iterdir()):
        if entry.is_dir():
            if entry.name in names:
                shutil.copytree(entry, staging_include / entry.name)
        else:
            shutil.copy2(entry, staging_include / entry.name)


def create_service_file(srv_file, project_directory, msg_index):
    """
    Create a service file based on the template, replacing the appropriate placeholders.
    The file is saved in <g.script_directory>/include/<project_directory>/srv.

    :param srv_file: Path to the .srv file
    :param project_directory: Path to the project directory
    :param msg_index: (package, message name) to .msg path, for the nested definitions
    """
    template_path = os.path.join(g.script_directory, "templates", "ServiceTemplate.hpp")

    # Extract the project name from the project directory path
    project_name = os.path.basename(project_directory)

    # Determine the target directory in include/<project_name>/srv
    include_project_srv_dir = os.path.join(
        g.generated_dir, "include", project_name, "srv"
    )

    # Recreate the directory to ensure it's clean
    os.makedirs(include_project_srv_dir, exist_ok=True)

    # Read the template
    with open(template_path, "r") as template_file:
        template_content = template_file.read()

    # Extract service name from the file
    service_name = os.path.basename(srv_file).replace(".srv", "")

    # Read the service file and split it into request and response parts
    with open(srv_file, "r", encoding="utf-8") as srv_file_content:
        srv_content = srv_file_content.read()

    with open(srv_file, "r", encoding="utf-8") as srv_file_content:
        lines = srv_file_content.readlines()

    # Split the content into request and response sections
    if "---" in srv_content:
        request_content, response_content = srv_content.split("---", 1)
    else:
        # If no '---' line is found, it's not a valid service file.
        print(f"Invalid service file format: {srv_file}")
        return

    includes = []

    for line in lines:
        line = line.strip()

        # Ignore comments by splitting at '#' and taking the part before it
        line = line.split("#", 1)[0].strip()

        # Skip empty lines
        if not line or line[0] == "-":
            continue

        parts = line.split()
        if len(parts) == 2:
            data_type, data_name = parts

            # Transform the data type for arrays
            transformed_type, base_type, subproject_path, found_type = (
                transform_data_type(data_type, project_name)
            )

            # Check if the type is a known message type (not a primitive)
            if not found_type and transformed_type != "Header":
                # Use the preferred include format with relative path
                if not subproject_path:
                    subproject_path = project_name

                snake_str = re.sub(
                    r"(?<!^)(?=[A-Z][a-z]|(?<=[a-z])[A-Z]|(?<=[0-9])(?=[A-Z]))",
                    "_",
                    base_type,
                ).lower()
                snake_str = snake_str.replace("__", "_")
                includes.append(
                    f'#include "../../{subproject_path}/msg/{snake_str}.hpp"'
                )

    # Process the request and response contents
    request_includes, request_members, request_buffer_members, request_buffer_size = (
        process_service_content(request_content, project_name)
    )
    (
        response_includes,
        response_members,
        response_buffer_members,
        response_buffer_size,
    ) = process_service_content(response_content, project_name)

    # Replace placeholders in the template
    class_name = service_name.replace("_", "")
    service_content = template_content.replace("@@SERVICE_NAME@@", class_name)
    definitions = {
        part: definition_text(
            content.split("\n"), f"{srv_file} ({part.lower()})", project_name, set(), msg_index)
        for part, content in (("REQUEST", request_content), ("RESPONSE", response_content))
    }
    service_content = service_content.replace("@@INCLUDE_PATH@@", "\n".join(includes))
    service_content = service_content.replace(
        "@@REQUEST_INCLUDES@@", "\n".join(request_includes)
    )
    service_content = service_content.replace(
        "@@REQUEST_MEMBERS@@", "\n  ".join(request_members)
    )

    request_set_buffer_member_string = ""
    request_get_buffer_member_string = ""
    request_equal_buffer_member_string = ""
    response_set_buffer_member_string = ""
    response_get_buffer_member_string = ""
    response_equal_buffer_member_string = ""

    for bm in request_buffer_members:
        request_set_buffer_member_string += f"::raisin::setBuffer(buffer, {bm});\n"
        request_get_buffer_member_string += f"temp = ::raisin::getBuffer(temp, {bm});\n"
        request_equal_buffer_member_string += f"&& this->{bm} == other.{bm} \n"

    for bm in response_buffer_members:
        response_set_buffer_member_string += f"::raisin::setBuffer(buffer, {bm});\n"
        response_get_buffer_member_string += (
            f"temp = ::raisin::getBuffer(temp, {bm});\n"
        )
        response_equal_buffer_member_string += f"&& this->{bm} == other.{bm} \n"

    service_content = service_content.replace(
        "@@REQUEST_SET_BUFFER_MEMBERS@@", request_set_buffer_member_string
    )
    modified_request_set_buffer_member_string = "\n".join(
        "buffer = " + line for line in request_set_buffer_member_string.splitlines()
    )
    service_content = service_content.replace(
        "@@REQUEST_SET_BUFFER_MEMBERS2@@", modified_request_set_buffer_member_string
    )
    service_content = service_content.replace(
        "@@REQUEST_GET_BUFFER_MEMBERS@@", request_get_buffer_member_string
    )
    service_content = service_content.replace(
        "@@REQUEST_EQUAL_BUFFER_MEMBERS@@", request_equal_buffer_member_string
    )
    service_content = service_content.replace(
        "@@REQUEST_BUFFER_SIZE@@", "\n  ".join(request_buffer_size)
    )

    service_content = service_content.replace(
        "@@RESPONSE_SET_BUFFER_MEMBERS@@", response_set_buffer_member_string
    )
    modified_response_set_buffer_member_string = "\n".join(
        "buffer = " + line for line in response_set_buffer_member_string.splitlines()
    )
    service_content = service_content.replace(
        "@@RESPONSE_SET_BUFFER_MEMBERS2@@", modified_response_set_buffer_member_string
    )
    service_content = service_content.replace(
        "@@RESPONSE_GET_BUFFER_MEMBERS@@", response_get_buffer_member_string
    )
    service_content = service_content.replace(
        "@@RESPONSE_EQUAL_BUFFER_MEMBERS@@", response_equal_buffer_member_string
    )
    service_content = service_content.replace(
        "@@RESPONSE_BUFFER_SIZE@@", "\n  ".join(response_buffer_size)
    )

    service_content = service_content.replace(
        "@@RESPONSE_INCLUDES@@", "\n".join(response_includes)
    )
    service_content = service_content.replace(
        "@@RESPONSE_MEMBERS@@", "\n  ".join(response_members)
    )

    buffer_member_string = ", ".join(response_buffer_members)
    buffer_member_string = (
        f", {buffer_member_string}" if response_buffer_members else buffer_member_string
    )
    service_content = service_content.replace(
        "@@RESPONSE_BUFFER_MEMBERS@@", buffer_member_string
    )
    service_content = service_content.replace("@@PROJECT_NAME@@", project_name)

    # Create the service file in the <g.script_directory>/include/<project_directory>/srv directory
    snake_str = re.sub(
        r"(?<!^)(?=[A-Z][a-z]|(?<=[a-z])[A-Z]|(?<=[0-9])(?=[A-Z]))", "_", service_name
    ).lower()
    snake_str = snake_str.replace("__", "_")
    output_path = os.path.join(include_project_srv_dir, f"{snake_str}.hpp")

    for part, (definition, definition_hash) in definitions.items():
        service_content = service_content.replace(f"@@{part}_DEFINITION_HASH@@", definition_hash)
        service_content = service_content.replace(
            f"@@{part}_DEFINITION@@", cpp_bytes_literal(definition))

    with open(output_path, "w") as output_file:
        output_file.write(service_content)


def build_string_size_expr(string_type, value_expr):
    if string_type == "std::u16string":
        return f"{value_expr}.size() * sizeof(char16_t)"
    return f"{value_expr}.size()"


def normalize_cpp_literal(data_type, value):
    if data_type == "bool" and value.lower() in {"true", "false"}:
        return value.lower()
    return value


def normalize_cpp_constant(data_type, definition):
    if data_type != "bool":
        return definition
    name, value = definition.split("=", 1)
    return f"{name.rstrip()}={normalize_cpp_literal(data_type, value.strip())}"


def build_sequence_size_entry(is_vector, base_type, data_name, line_suffix):
    if base_type in STRING_TYPES:
        string_size_expr = build_string_size_expr(base_type, "v")
        loop = f"for (const auto& v : {data_name}) temp += sizeof(uint32_t) + {string_size_expr};"
        if is_vector:
            return f"temp += sizeof(uint32_t); \n {loop}{line_suffix}"
        return f"{loop}{line_suffix}"

    if base_type in TYPE_MAPPING.values():
        size_expr = f"{data_name}.size() * sizeof({base_type})"
        if is_vector:
            return f"temp += sizeof(uint32_t) + {size_expr};{line_suffix}"
        return f"temp += {size_expr};{line_suffix}"

    loop = f"for (const auto& v : {data_name}) temp += v.getSize();"
    if is_vector:
        return f"temp += sizeof(uint32_t); \n {loop}{line_suffix}"

    return f"{loop}{line_suffix}"


def process_service_content(content, project_name):
    """
    Process the service content (either request or response part).
    It returns the includes, members, and buffer_members lists.
    """
    includes = []
    members = []
    buffer_members = []
    buffer_size = []

    for line in content.splitlines():
        line = line.strip()

        # Ignore comments
        line = line.split("#", 1)[0].strip()

        # Skip empty lines
        if not line:
            continue

        parts = line.split()
        parts_in_two = line.split(" ", 1)

        if len(parts) < 4 and "=" not in parts_in_two[1]:
            initial_value = ""
            if len(parts) == 3:
                data_type, data_name, initial_value = parts
            else:
                data_type, data_name = parts

            # Transform the data type for arrays
            transformed_type, base_type, subproject_path, found_type = (
                transform_data_type(data_type, project_name)
            )
            data_name = re.sub(
                r"(?<!^)(?=[A-Z][a-z]|(?<=[a-z])[A-Z]|(?<=[0-9])(?=[A-Z]))",
                "_",
                data_name,
            ).lower()
            data_name = data_name.replace("__", "_")

            # Check if the type is a known message type (not a primitive)
            if not found_type and transformed_type != "Header":
                # Use the preferred include format with relative path
                includes.append(
                    f'#include "../../{subproject_path}/msg/{base_type}.hpp"'
                )

            members.append(f"using _{data_name}_type = {transformed_type};")
            if len(parts) == 3:
                initial_value = normalize_cpp_literal(data_type, initial_value)
                members.append(f"{transformed_type} {data_name} = {initial_value};")
            else:
                members.append(f"{transformed_type} {data_name};")

            buffer_members.append(f"{data_name}")

            is_vector = transformed_type.startswith("std::vector")
            if is_vector or transformed_type.startswith("std::array"):
                buffer_size.append(
                    build_sequence_size_entry(is_vector, base_type, data_name, "\n")
                )
            else:
                if transformed_type in STRING_TYPES:
                    string_size_expr = build_string_size_expr(
                        transformed_type, data_name
                    )
                    buffer_size.append(
                        f"temp += sizeof(uint32_t) + {string_size_expr};\n"
                    )
                elif (
                    transformed_type in TYPE_MAPPING.values()
                    and transformed_type != "std::string"
                    and transformed_type != "std::u16string"
                ):
                    buffer_size.append(f"temp += sizeof({data_name});\n")
                else:
                    buffer_size.append(f"temp += {data_name}.getSize();\n")

        elif "=" in line:
            parts = line.split(" ", 1)
            definition = normalize_cpp_constant(parts[0], parts[1])
            members.append(f"static constexpr {TYPE_MAPPING[parts[0]]} {definition};")

    return includes, members, buffer_members, buffer_size


def find_topic_directories(search_directories):
    """
    Search for all subdirectories in <g.script_directory> containing 'CMakeLists.txt'.
    Return a list of these directories.
    The function will not search further into subdirectories once a 'CMakeLists.txt' file is found.
    :param search_directories: A list of directories to search (e.g., ['src', 'messages']).
    """

    topic_directories = []

    # Walk through the specified directories
    for search_dir in search_directories:
        search_path = os.path.join(g.script_directory, search_dir)

        for root, dirs, files in os.walk(search_path):
            if "msg" in dirs or "srv" in dirs:
                # Add the directory containing CMakeLists.txt to the list
                topic_directories.append(root)
                # Do not recurse into subdirectories (clear the dirs list)
                dirs.clear()

    return topic_directories


def find_project_directories(
    search_directories,
    install_dir,
    packages_to_ignore=None,
    repos_to_ignore=None,
    packages_allowed=None,
):
    """
    Search for all subdirectories in <g.script_directory> containing 'CMakeLists.txt'.
    Return a list of these directories.
    The function will not search further into subdirectories once a 'CMakeLists.txt' file is found.

    :param install_dir:
    :param packages_to_ignore:
    :param search_directories: A list of directories to search (e.g., ['src', 'messages']).
    """

    if packages_to_ignore is None:
        packages_to_ignore = []
    repo_ignore_set = set(repos_to_ignore or [])
    allow_set = set(packages_allowed) if packages_allowed is not None else None
    project_directories = []

    # Walk through the specified directories
    for search_dir in search_directories:
        search_path = os.path.join(g.script_directory, search_dir)

        for root, dirs, files in os.walk(search_path):
            if repo_ignore_set:
                repo_name = get_repo_name_from_path(root)
                if repo_name and repo_name in repo_ignore_set:
                    dirs.clear()
                    continue
            project_name = os.path.basename(root)
            if project_name in packages_to_ignore:
                dirs.clear()
                continue
            if "CMakeLists.txt" in files:
                # Do not recurse into subdirectories (clear the dirs list)
                dirs.clear()
                if allow_set is not None and project_name not in allow_set:
                    continue
                # Add the directory containing CMakeLists.txt to the list
                project_directories.append(root)

    packages_by_name = {os.path.basename(d): d for d in project_directories}

    for project_directory in project_directories:
        # Directories to copy
        directories_to_copy = ["resource", "config", "scripts"]

        for directory in directories_to_copy:
            # Construct the target directory path
            target_directory = os.path.join(
                g.script_directory,
                install_dir,
                directory,
                os.path.basename(project_directory),
            )

            # Ensure the target directory exists, create it if not
            source_dir = os.path.join(project_directory, directory)

            # Check if the source directory exists
            if os.path.exists(source_dir):
                # Define the target path for this directory
                os.makedirs(target_directory, exist_ok=True)
                target_path = os.path.join(target_directory, directory)

                # Resources shared by the repository go in first so the package's own files replace them.
                if directory == "resource":
                    for base in _resource_base_packages(project_directory):
                        base_dir = packages_by_name.get(base)
                        if base_dir is None or not os.path.isdir(os.path.join(base_dir, "resource")):
                            print(f"❌ {os.path.basename(_repo_directory(project_directory))}/properties_base names '{base}', which has no resource/ in this workspace")
                            sys.exit(1)
                        shutil.copytree(os.path.join(base_dir, "resource"), target_path, dirs_exist_ok=True)

                # Copy the entire directory
                shutil.copytree(source_dir, target_path, dirs_exist_ok=True)

    return project_directories


def _repo_directory(project_directory):
    """The repository folder directly under src/ that holds the package."""
    src = os.path.join(g.script_directory, "src")
    return os.path.join(src, os.path.relpath(project_directory, src).split(os.sep)[0])


def _resource_base_packages(project_directory):
    """Packages listed in <repo>/properties_base (one per line) whose resource/ underlies every
    other package of that repository; empty for those packages themselves and without the file."""
    marker = os.path.join(_repo_directory(project_directory), "properties_base")
    if not os.path.isfile(marker):
        return []
    with open(marker, "r", encoding="utf-8") as f:
        bases = [line.strip() for line in f if line.strip() and not line.startswith("#")]
    return [] if os.path.basename(project_directory) in bases else bases


def find_interface_files(
    search_directories,
    interface_types,
    packages_to_ignore=None,
    repos_to_ignore=None,
    packages_allowed=None,
):
    """
    Finds ROS interface files (e.g., .action, .msg, .srv) in specified directories.

    Args:
        g.script_directory (str): The base path from which to search.
        search_directories (list): A list of subdirectories to search within.
        interface_types (list): A list of interface types to find, e.g., ['action', 'msg', 'srv'].
        packages_to_ignore (list, optional): A list of package names to skip. Defaults to None.

    Returns:
        tuple: A tuple of lists, where each list contains the file paths for an interface
               type, in the same order as specified in `interface_types`.
    """
    if packages_to_ignore is None:
        packages_to_ignore = []
    repo_ignore_set = set(repos_to_ignore or [])
    allow_set = set(packages_allowed) if packages_allowed is not None else None

    # This dictionary maps an interface type (e.g., 'action') to its file extension
    # and the list where its found files will be stored.
    interface_map = {interface: (f".{interface}", []) for interface in interface_types}

    for search_dir in search_directories:
        search_path = Path(g.script_directory) / search_dir
        generated_dest_dir = Path(g.generated_dir) / "include"

        if not os.path.isdir(search_path):
            continue

        for root, dirs, files in os.walk(search_path):
            if repo_ignore_set:
                repo_name = get_repo_name_from_path(root)
                if repo_name and repo_name in repo_ignore_set:
                    dirs.clear()
                    continue
            # Prune the search if the package directory should be ignored
            if os.path.basename(root) in packages_to_ignore:
                dirs.clear()
                continue

            owns_interfaces = any(
                (Path(root) / kind).is_dir() for kind in ("msg", "srv", "action")
            )
            if owns_interfaces and allow_set is not None:
                if os.path.basename(root) not in allow_set:
                    dirs.clear()
                    continue

            if (Path(root) / "include").is_dir():
                if (Path(root) / "msg").is_dir() or (Path(root) / "srv").is_dir():
                    shutil.copytree(
                        Path(root) / "include", generated_dest_dir, dirs_exist_ok=True
                    )

            # The name of the directory we are currently in (e.g., 'msg', 'srv')
            current_dir_name = os.path.basename(root)

            # Check if this directory's name matches an interface type we're looking for
            if current_dir_name in interface_map:
                extension, target_list = interface_map[current_dir_name]

                for filename in files:
                    if filename.endswith(extension):
                        full_path = os.path.join(root, filename)
                        target_list.append(full_path)

                # We found an interface directory (e.g., '.../my_package/msg'),
                # so we don't need to search its subdirectories.
                dirs.clear()

    # Extract the populated lists from the map in the correct order
    # and return them as a tuple.
    return tuple(interface_map[interface][1] for interface in interface_types)


def build_dependency_graph(project_directories):
    """
    Build a dependency graph from the list of project directories.
    Each node is a project, and edges represent dependencies (based on find_package).

    The graph is a defaultdict where:
    - key: project_name
    - value: set of dependencies (projects that project_name depends on)

    Parameters:
    - project_directories: List of directories containing the projects.

    Returns:
    - graph: A dictionary where each project has a set of dependencies.
    - in_degree: A dictionary tracking how many dependencies each project has.
    """
    graph = defaultdict(list)

    # Iterate through each project directory
    for project_dir in project_directories:
        # Path to the CMakeLists.txt file for this project
        cmake_file_path = os.path.join(project_dir, "CMakeLists.txt")

        # Find the project name (assumes the project name is the directory name or can be derived)
        project_name = os.path.basename(project_dir)

        # Get the dependencies of this project
        dependencies = find_dependencies(cmake_file_path)
        graph[project_name] = dependencies

    for key in list(graph.keys()):
        # Keep only elements in the list that are keys of the defaultdict
        graph[key] = [elem for elem in graph[key] if elem in graph]

    return graph


def find_dependencies(cmake_file_path):
    dependencies = []
    try:
        with open(cmake_file_path, "r") as cmake_file:
            # Read the entire file as a single string to handle multi-line target_link_libraries
            cmake_content = cmake_file.read()

        # Define the regex pattern to match "raisin_find_package(SOMETHING)"
        pattern = r"raisin_find_package\((.*?)\)"

        # List of keywords to ignore (in capital letters)
        ignored_keywords = {
            "REQUIRED",
            "VERSION",
            "CONFIG",
            "COMPONENTS",
            "QUIET",
            "EXACT",
        }

        # Use re.findall() to find all matches for the pattern
        matches = re.findall(pattern, cmake_content)

        # Filter out matches that are keywords in capital letters
        for match in matches:
            if match not in ignored_keywords:
                modified_match = match
                for cmake_keyword in ignored_keywords:
                    modified_match = modified_match.replace(cmake_keyword, "").strip()

                dependencies.append(modified_match)

        return dependencies

    except FileNotFoundError:
        print(f"Error: The file at {cmake_file_path} was not found.")
    except Exception as e:
        print(f"An error occurred: {e}")

    return dependencies


def move_key_before(dep, keys, key):
    """
    Move `key` right before `before_key` in the list of keys,
    but only if it's not already before `before_key`.
    """

    # Find the index of before_key
    dep_index = keys.index(dep)
    key_index = keys.index(key)

    # Check if the key is already before the before_key
    if key_index > dep_index:
        return keys  # Return the original list without changes

    # Remove the key from its current position
    keys.remove(key)

    # Insert the key right before the given before_key
    keys.insert(dep_index, key)

    return keys


def topological_sort(graph, keys):
    """
    Perform a topological sort on the dependency graph.
    Returns a list of keys sorted in dependency order.
    """

    # Iterate over the keys and check if they appear in the values
    original_keys = keys.copy()

    for i in range(20):
        previous_keys = keys.copy()
        for key in original_keys:
            for dep in graph[key]:  # For each key's dependencies in its value
                if dep in graph:
                    # Move the dependent `dep` before the key in the list, if not already before
                    keys = move_key_before(dep, keys, key)

        if previous_keys == keys:
            return keys

        if i == 19:
            print(f"Cyclic dependency detected")
            sys.exit(1)

    return keys


def update_cmake_file(
    project_directories,
    cmake_dir,
    build_test_enabled: bool,
    generated_install_dir: str = "generated/include",
):
    """
    Generate a new CMakeLists.txt file by adding projects that either match
    the global 'g.build_pattern' (if not empty) or all projects, including their
    full dependency trees.
    """
    # 1. Always build the full dependency graph first to know all relationships
    full_graph = build_dependency_graph(project_directories)
    all_project_names = list(full_graph.keys())

    projects_to_include = set()

    # 2. If g.build_pattern is set, filter projects. Otherwise, include all.
    if not g.build_pattern:
        # If g.build_pattern is empty, include all discovered projects
        projects_to_include = set(all_project_names)
    else:
        # Find initial projects matching the build patterns
        initial_matches = {
            name
            for name in all_project_names
            for pattern in g.build_pattern
            if fnmatch.fnmatch(name, pattern)
        }

        # Find all dependencies for the matched projects recursively
        queue = list(initial_matches)
        visited = set()
        while queue:
            project_name = queue.pop(0)
            if project_name in visited:
                continue

            visited.add(project_name)
            projects_to_include.add(project_name)

            # Add its dependencies to the queue to be processed
            dependencies = full_graph.get(project_name, [])
            queue.extend(dependencies)

    # 3. Create a new graph containing only the projects to be included
    filtered_graph = {
        project: [dep for dep in deps if dep in projects_to_include]
        for project, deps in full_graph.items()
        if project in projects_to_include
    }

    # 4. Perform a topological sort on the filtered set of projects
    sorted_project_names = list(filtered_graph.keys())
    for _ in range(2):  # Assuming this double-sort is for stabilization
        sorted_project_names = topological_sort(filtered_graph, sorted_project_names)

    # 5. Generate the CMakeLists.txt content from the sorted, filtered list
    template_path = os.path.join(g.script_directory, "templates", "CMakeLists.txt")
    with open(template_path, "r") as template_file:
        cmake_template_content = template_file.read()

    # Create a quick lookup from project name to its full directory path
    project_dir_map = {os.path.basename(d): d for d in project_directories}

    subdirectory_lines = []
    for project_name in sorted_project_names:
        if project_name in project_dir_map:
            project_dir = project_dir_map[project_name]
            if (Path(project_dir) / "CMakeLists.txt").is_file():
                project_dir = project_dir.replace("\\", "/")
                subdirectory_lines.append(f"add_subdirectory({project_dir})")

    cmake_content = cmake_template_content.replace(
        "@@SUB_PROJECT@@", "\n".join(subdirectory_lines)
    )
    cmake_content = cmake_content.replace(
        "@@GENERATED_INSTALL_DIR@@", generated_install_dir
    )
    cmake_content = cmake_content.replace("@@SCRIPT_DIR@@", g.script_directory)
    cmake_content = cmake_content.replace(
        "@@RAISIN_BUILD_TEST_OVERRIDE@@",
        (
            ""
            if build_test_enabled
            else 'set(RAISIN_BUILD_TEST OFF CACHE BOOL "Build unit tests for the project" FORCE)'
        ),
    )

    cmake_file_path = os.path.join(g.script_directory, "CMakeLists.txt")

    with open(cmake_file_path, "w") as cmake_file:
        cmake_file.write(cmake_content)

    print(
        f"📂 Generated CMakeLists.txt at {cmake_file_path} with {len(subdirectory_lines)} projects."
    )


def transform_data_type(data_type, project_name):
    """
    Transform the data type based on whether it ends in [] or [N].
    """
    found_type = False
    subproject_path = ""

    # Split the data_type by '/' and take the last part
    if "/" in data_type:
        subproject_path, data_type = data_type.rsplit("/", 1)
        if not data_type:
            data_type = subproject_path
            subproject_path = ""

    stripped_data_type = data_type.split("<", 1)[0]
    stripped_data_type = stripped_data_type.split(">", 1)[0]

    # Check for array types (with [] or [N])
    if match := re.match(r"([a-zA-Z0-9_]+)\[(\d+)\]", data_type):
        # Fixed-size array ([N])
        base_type, size = match.groups()
        if base_type in TYPE_MAPPING:
            converted_base_type = TYPE_MAPPING[base_type]
            return (
                f"std::array<{converted_base_type}, {size}>",
                converted_base_type,
                subproject_path,
                base_type in TYPE_MAPPING,
            )
        elif not subproject_path:
            return (
                f"std::array<{project_name}::msg::{base_type}, {size}>",
                base_type,
                subproject_path,
                False,
            )
        elif subproject_path:
            return (
                f"std::array<{subproject_path}::msg::{base_type}, {size}>",
                base_type,
                subproject_path,
                False,
            )
    elif data_type.endswith("]"):
        base_type = data_type.split("[", 1)[0]  # Remove the '[]'
        if base_type in TYPE_MAPPING:
            base_type = TYPE_MAPPING[base_type]
            found_type = True
            return f"std::vector<{base_type}>", base_type, subproject_path, found_type
        elif not subproject_path:
            return (
                f"std::vector<{project_name}::msg::{base_type}>",
                base_type,
                subproject_path,
                False,
            )
        elif subproject_path:
            return (
                f"std::vector<{subproject_path}::msg::{base_type}>",
                base_type,
                subproject_path,
                False,
            )
    elif stripped_data_type in TYPE_MAPPING:
        return (
            TYPE_MAPPING[stripped_data_type],
            TYPE_MAPPING[stripped_data_type],
            subproject_path,
            True,
        )
    elif subproject_path:
        return f"{subproject_path}::msg::{data_type}", data_type, subproject_path, False
    else:
        return f"{project_name}::msg::{data_type}", data_type, subproject_path, False


def create_action_file(action_file, project_directory):
    """
    Create a message file based on the template, replacing '@@MESSAGE_NAME@@' with the message file name.
    The file is saved in <g.script_directory>/include/<project_directory>/msg.
    """
    template_path = os.path.join(g.script_directory, "templates", "ActionTemplate.hpp")

    # Extract the project name from the project directory path
    project_name = os.path.basename(project_directory)

    # Determine the target directory in include/<project_name>/msg
    include_project_msg_dir = os.path.join(
        g.generated_dir, "include", project_name, "action"
    )

    # Delete the entire include directory before generating new files
    os.makedirs(include_project_msg_dir, exist_ok=True)  # Recreate it

    # Read the template
    with open(template_path, "r") as template_file:
        template_content = template_file.read()

    # Replace the placeholder with the message file name
    message_name = str(os.path.basename(action_file).replace(".action", ""))
    class_name = message_name.replace("_", "")
    message_content = template_content.replace(
        "@@LOWER_MESSAGE_NAME@@", class_name.lower()
    )
    message_content = message_content.replace("@@MESSAGE_NAME@@", class_name)
    message_content = message_content.replace("@@PROJECT_NAME@@", project_name)

    # Create the message file in the <g.script_directory>/include/<project_directory>/msg directory
    snake_str = re.sub(
        r"(?<!^)(?=[A-Z][a-z]|(?<=[a-z])[A-Z]|(?<=[0-9])(?=[A-Z]))", "_", message_name
    ).lower()
    snake_str = snake_str.replace("__", "_")
    output_path = os.path.join(include_project_msg_dir, f"{snake_str}.hpp")

    with open(output_path, "w") as output_file:
        output_file.write(message_content)

    ### create other interface files
    action_path = Path(action_file)
    # --- 1. Read the action file ---
    try:
        action_file_content = action_path.read_text()
    except FileNotFoundError:
        print(f"❌ ERROR: File not found at '{action_path}'. Please check the path.")
        return
    except Exception as e:
        print(f"❌ ERROR: Could not read file: {e}")
        return

    msg_dir = Path(g.script_directory) / "temp" / project_name / "msg"
    srv_dir = Path(g.script_directory) / "temp" / project_name / "srv"
    msg_dir.mkdir(parents=True, exist_ok=True)
    srv_dir.mkdir(parents=True, exist_ok=True)

    # --- 3. Split the action file content ---
    parts = action_file_content.split("---")
    if len(parts) != 3:
        print(
            f"❌ ERROR: Invalid action file format of {action_file}. Must contain two '---' separators."
        )
        return

    goal_content, result_content, feedback_content = [part.strip() for part in parts]

    # --- 4. Write each message file ---
    message_definitions = {
        f"{class_name}Goal.msg": goal_content,
        f"{class_name}Result.msg": result_content,
        f"{class_name}Feedback.msg": feedback_content,
    }

    for filename, content in message_definitions.items():
        file_path = msg_dir / filename
        file_path.write_text(content)

    send_goal_content = (
        f"{class_name}Goal goal\n"
        + "unique_identifier_msgs/UUID goal_id\n"
        + "---\n"
        + "bool accepted\n"
        + "builtin_interfaces/Time stamp"
    )
    file_path = srv_dir / f"{class_name}SendGoal.srv"
    file_path.write_text(send_goal_content)

    get_result_content = (
        "unique_identifier_msgs/UUID goal_id\n"
        + "---\n"
        + f"{class_name}Result result\n"
        + "uint8 status"
    )
    file_path = srv_dir / f"{class_name}GetResult.srv"
    file_path.write_text(get_result_content)

    feedback_message_content = (
        f"{class_name}Feedback feedback\n" + "unique_identifier_msgs/UUID goal_id"
    )
    file_path = msg_dir / f"{class_name}FeedbackMessage.msg"
    file_path.write_text(feedback_message_content)

    return (
        [str(msg_dir / name) for name in message_definitions] + [str(file_path)],
        [str(srv_dir / f"{class_name}SendGoal.srv"), str(srv_dir / f"{class_name}GetResult.srv")],
    )


def cpp_bytes_literal(text):
    """
    C++ string literal of the UTF-8 bytes of text: bytes outside printable ASCII as octal escapes, so
    the compiler's source and execution charsets do not matter, in short adjacent pieces that every
    compiler accepts.
    """
    pieces, piece = [], ""
    for byte in text.encode("utf-8"):
        char = chr(byte)
        piece += char if 32 <= byte < 127 and char not in '"\\?' else f"\\{byte:03o}"
        if len(piece) >= 1000:
            pieces.append(piece)
            piece = ""
    if piece or not pieces:
        pieces.append(piece)
    return "\n      ".join(f'"{piece}"' for piece in pieces)


SERIALIZATION_FORMAT = 1


def message_definition(msg_file, project_name, msg_index):
    """
    Return the message's definition and its hash, as definition_text() makes them.
    """
    with open(msg_file, "r", encoding="utf-8") as definition_file:
        return definition_text(definition_file.read().split("\n"), msg_file, project_name,
            {(project_name, Path(msg_file).stem)}, msg_index)


def definition_text(source_lines, label, project_name, seen, msg_index):
    """
    Return the definition read from source_lines followed by every message it nests, and the SHA-256
    of the serialization format line and that text.
    Lines are cut at '#' and stripped as the generator reads them; field lines also have their
    whitespace collapsed, constant lines keep their value as written, and lines the generator makes no
    member of are left out. A bare Header is the package's own Header, as the generator types it.
    A nested message found neither among the generated nor the installed messages fails generation.
    """
    def nested_of(data_type, project):
        base = re.sub(r"\[[^\]]*\]$", "", data_type)
        if base in TYPE_MAPPING or base.split("<", 1)[0] in ("string", "wstring"):
            return None
        package, _, name = base.rpartition("/")
        return (package.split("/", 1)[0] or project, name)

    def own_lines(raw_lines, where, project):
        lines, nested = [], []
        for raw in raw_lines:
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            parts = line.split(None, 1)
            if len(parts) == 2 and "=" in parts[1]:
                lines.append(line)
                continue
            if len(line.split()) > 3:
                print(f"[Warning] {where}: '{line}' is not a member of the generated message")
                continue
            lines.append(" ".join(line.split()))
            found = nested_of(parts[0], project)
            if found:
                nested.append(found)
        return lines, nested

    text, todo = own_lines(source_lines, label, project_name)
    sections, seen = {}, set(seen)
    while todo:
        key = todo.pop()
        if key in seen:
            continue
        seen.add(key)
        path = msg_index.get(key)
        if path is None:
            raise RuntimeError(
                f"{label}: no {key[0]}/msg/{key[1]}.msg among install/messages and this build's "
                f"messages; build or install package {key[0]} first, or fix the field type")
        with open(path, "r", encoding="utf-8") as definition_file:
            lines, more = own_lines(definition_file.read().split("\n"), path, key[0])
        sections[key] = lines
        todo.extend(more)
    for (project, name), lines in sorted(sections.items()):
        text += ["=" * 80, f"MSG: {project}/{name}"] + lines
    definition = "\n".join(text) + "\n"
    hashed = f"raisin serialization {SERIALIZATION_FORMAT}\n{definition}"
    return definition, hashlib.sha256(hashed.encode("utf-8")).hexdigest()


def create_message_file(msg_file, project_directory, msg_index):
    """
    Create a message file based on the template, replacing '@@MESSAGE_NAME@@' with the message file name.
    The file is saved in <g.script_directory>/include/<project_directory>/msg.
    """
    template_path = os.path.join(g.script_directory, "templates", "MessageTemplate.hpp")

    # Extract the project name from the project directory path
    project_name = os.path.basename(project_directory)

    # Determine the target directory in include/<project_name>/msg
    include_project_msg_dir = os.path.join(
        g.generated_dir, "include", project_name, "msg"
    )

    # Delete the entire include directory before generating new files
    os.makedirs(include_project_msg_dir, exist_ok=True)  # Recreate it

    # Read the template
    with open(template_path, "r") as template_file:
        template_content = template_file.read()

    # Replace the placeholder with the message file name
    message_name = os.path.basename(msg_file).replace(".msg", "")
    class_name = message_name.replace("_", "")
    message_content = template_content.replace("@@MESSAGE_NAME@@", class_name)
    message_content = message_content.replace("@@PROJECT_NAME@@", project_name)

    # Read the message file and process its contents
    with open(msg_file, "r") as msg_file_content:
        lines = msg_file_content.readlines()

    includes = []
    members = []
    buffer_members = []
    buffer_size = []

    for line in lines:
        line = line.strip()

        # Ignore comments by splitting at '#' and taking the part before it
        line = line.split("#", 1)[0].strip()

        # Skip empty lines
        if not line:
            continue

        parts = line.split()
        parts_in_two = line.split(" ", 1)

        if len(parts) < 4 and "=" not in parts_in_two[1]:
            initial_value = ""
            if len(parts) == 3:
                data_type, data_name, initial_value = parts
            else:
                data_type, data_name = parts

            # Transform the data type for arrays
            transformed_type, base_type, subproject_path, found_type = (
                transform_data_type(data_type, project_name)
            )
            data_name = re.sub(
                r"(?<!^)(?=[A-Z][a-z]|(?<=[a-z])[A-Z]|(?<=[0-9])(?=[A-Z]))",
                "_",
                data_name,
            ).lower()
            data_name = data_name.replace("__", "_")

            # Check if the type is a known message type (not a primitive)
            if not found_type:
                # Use the preferred include format with relative path
                if not subproject_path:
                    subproject_path = project_name

                if data_type != "Header":
                    snake_str = re.sub(
                        r"(?<!^)(?=[A-Z][a-z]|(?<=[a-z])[A-Z]|(?<=[0-9])(?=[A-Z]))",
                        "_",
                        base_type,
                    ).lower()
                    snake_str = snake_str.replace("__", "_")
                    includes.append(
                        f'#include "../../{subproject_path}/msg/{snake_str}.hpp"'
                    )
                else:
                    includes.append(f'#include "../../std_msgs/msg/header.hpp"')

            members.append(f"using _{data_name}_type = {transformed_type};")
            if len(parts) == 3:
                initial_value = normalize_cpp_literal(data_type, initial_value)
                members.append(f"{transformed_type} {data_name} = {initial_value};")
            else:
                members.append(f"{transformed_type} {data_name};")
            buffer_members.append(data_name)

            is_vector = transformed_type.startswith("std::vector")
            if is_vector or transformed_type.startswith("std::array"):
                buffer_size.append(
                    build_sequence_size_entry(is_vector, base_type, data_name, "")
                )
            else:
                if transformed_type in STRING_TYPES:
                    string_size_expr = build_string_size_expr(
                        transformed_type, data_name
                    )
                    buffer_size.append(
                        f"temp += sizeof(uint32_t) + {string_size_expr};"
                    )
                elif (
                    transformed_type in TYPE_MAPPING.values()
                    and transformed_type != "std::string"
                    and transformed_type != "std::u16string"
                ):
                    buffer_size.append(f"temp += sizeof({data_name});")
                else:
                    buffer_size.append(f"temp += {data_name}.getSize();")

        elif "=" in line:
            parts = line.split(" ", 1)
            definition = normalize_cpp_constant(parts[0], parts[1])
            members.append(f"static constexpr {TYPE_MAPPING[parts[0]]} {definition};")

    # Insert includes and members into the template
    message_content = message_content.replace("@@INCLUDE_PATH@@", "\n".join(includes))
    message_content = message_content.replace("@@MEMBERS@@", "\n  ".join(members))
    message_content = message_content.replace(
        "@@BUFFER_SIZE_EXPRESSION@@", "\n  ".join(buffer_size)
    )

    set_buffer_member_string = ""
    get_buffer_member_string = ""
    equal_buffer_member_string = ""

    for bm in buffer_members:
        set_buffer_member_string += f"::raisin::setBuffer(buffer, {bm});\n"

    for bm in buffer_members:
        get_buffer_member_string += f"temp = ::raisin::getBuffer(temp, {bm});\n"

    for bm in buffer_members:
        equal_buffer_member_string += f"&& this->{bm} == other.{bm} \n"

    message_content = message_content.replace(
        "@@SET_BUFFER_MEMBERS@@", set_buffer_member_string
    )
    modified_set_buffer_member_string = "\n".join(
        "buffer = " + line for line in set_buffer_member_string.splitlines()
    )
    message_content = message_content.replace(
        "@@SET_BUFFER_MEMBERS2@@", modified_set_buffer_member_string
    )
    message_content = message_content.replace(
        "@@GET_BUFFER_MEMBERS@@", get_buffer_member_string
    )
    message_content = message_content.replace(
        "@@EQUAL_BUFFER_MEMBERS@@", equal_buffer_member_string
    )

    # Create the message file in the <g.script_directory>/include/<project_directory>/msg directory
    snake_str = re.sub(
        r"(?<!^)(?=[A-Z][a-z]|(?<=[a-z])[A-Z]|(?<=[0-9])(?=[A-Z]))", "_", message_name
    ).lower()
    snake_str = snake_str.replace("__", "_")
    output_path = os.path.join(include_project_msg_dir, f"{snake_str}.hpp")

    # Last, so that "@@" inside a definition is never taken for a placeholder.
    definition, definition_hash = message_definition(msg_file, project_name, msg_index)
    message_content = message_content.replace("@@DEFINITION_HASH@@", definition_hash)
    message_content = message_content.replace("@@DEFINITION@@", cpp_bytes_literal(definition))

    with open(output_path, "w") as output_file:
        output_file.write(message_content)

    # print(f"Created message file: {output_path}")


def get_ubuntu_version():
    with open("/etc/os-release") as f:
        for line in f:
            if "VERSION=" in line:
                version = line.split("=")[1].strip().strip('"')
                match = re.search(r"(\d+\.\d+)", version)
                if match:
                    return match.group(1)
    return None


def get_packages_to_ignore():
    """
    Gets packages to ignore from multiple sources:
    1. configuration_setting.yaml (raisin_ignore section)
    2. packages_to_ignore file (for backward compatibility)
    Returns a combined list of packages to ignore.
    """
    ignore_packages = []

    # Get packages from configuration_setting.yaml
    try:
        _, _, config_ignore, _ = load_configuration()
        ignore_packages.extend(config_ignore)
    except Exception:
        pass  # If configuration loading fails, continue with file-based approach

    # Get packages from RAISIN_IGNORE file (backward compatibility)
    try:
        # Get the absolute path of the current script
        script_dir = os.path.dirname(os.path.abspath(__file__))
        # Construct the full path to 'RAISIN_IGNORE'
        file_path = os.path.join(script_dir, "RAISIN_IGNORE")

        # Read the file and add its lines to the list
        with open(file_path, "r") as file:
            file_lines = [line.strip() for line in file.readlines()]
            ignore_packages.extend(file_lines)

    except FileNotFoundError:
        pass  # File doesn't exist, that's okay
    except Exception as e:
        raise Exception(f"An error occurred while reading RAISIN_IGNORE file: {e}")

    # Remove duplicates while preserving order
    return list(dict.fromkeys(ignore_packages))


def get_repos_to_ignore():
    """
    Gets repositories to ignore from configuration_setting.yaml.

    Returns:
        list: Names of src/ subdirectories to skip entirely.
    """
    try:
        _, _, _, repos_to_ignore = load_configuration()
        return repos_to_ignore or []
    except Exception:
        return []


def _print_ignore_lists(packages_to_ignore, repos_to_ignore):
    """
    Display the currently configured package/repo ignore lists.
    """

    def format_list(items):
        return ", ".join(sorted(items)) if items else "none"

    click.echo(
        f"🚫 packages_to_ignore: {format_list(packages_to_ignore)} | "
        f"repos_to_ignore: {format_list(repos_to_ignore)}"
    )


def _discover_pure_cmake_projects(
    package_name, packages_to_ignore=None, repos_to_ignore=None
):
    """
    Read release.yaml files to find pure CMake projects that should be built up front.
    """
    packages_to_ignore = set(packages_to_ignore or [])
    repo_ignore_set = set(repos_to_ignore or [])
    src_root = Path(g.script_directory) / "src"
    if not src_root.is_dir():
        return []

    if package_name:
        repo_dirs = (
            [src_root / package_name] if (src_root / package_name).is_dir() else []
        )
        if not repo_dirs:
            click.echo(
                f"⚠️  pure_cmake: package '{package_name}' not found under src/. Skipping pure_cmake scan.",
                err=True,
            )
            return []
    else:
        repo_dirs = [p for p in src_root.iterdir() if p.is_dir()]

    projects = []

    for repo_dir in repo_dirs:
        repo_relative = repo_dir.relative_to(src_root)
        repo_name = repo_relative.parts[0]
        if repo_ignore_set and repo_name in repo_ignore_set:
            continue

        release_yaml = repo_dir / "release.yaml"
        if not release_yaml.is_file():
            continue

        try:
            with open(release_yaml, "r", encoding="utf-8") as f:
                release_info = yaml.safe_load(f) or {}
        except yaml.YAMLError as e:
            print(f"⚠️  Warning: Could not parse {release_yaml}: {e}")
            continue

        pure_cmake_entries = release_info.get("pure_cmake") or []
        if not pure_cmake_entries:
            continue
        if not isinstance(pure_cmake_entries, list):
            print(
                f"⚠️  Warning: 'pure_cmake' in {release_yaml} must be a list. Skipping."
            )
            continue

        for entry in pure_cmake_entries:
            if isinstance(entry, dict):
                project = entry.get("name", "")
                raw_args = entry.get("cmake_args", [])
                # cmake_args can be a list (applies to all) or a dict keyed by architecture
                if isinstance(raw_args, dict):
                    arch = platform.machine()  # e.g. "x86_64", "aarch64"
                    cmake_args = raw_args.get(arch, [])
                else:
                    cmake_args = raw_args
            else:
                project = entry
                cmake_args = []

            if (
                not project
                or project in packages_to_ignore
                or os.path.isabs(project)
                or ".." in Path(project).parts
            ):
                continue

            project_dir = repo_dir / project
            if not project_dir.is_dir():
                print(
                    f"⚠️  pure_cmake project '{project}' listed in {release_yaml} not found at {project_dir}"
                )
                continue

            projects.append((repo_name, project, project_dir, cmake_args))

    return projects


def build_pure_cmake_projects(
    install_dir,
    build_type,
    package_name,
    packages_to_ignore=None,
    repos_to_ignore=None,
    force_rebuild=False,
    raisin_march: Optional[str] = None,
):
    """
    Build pure CMake projects in one configuration and install them to install_dir.

    The configuration is build_type when given, otherwise RAISIN_PURE_CMAKE_TYPE,
    otherwise release. Only one is built because install_dir is shared across
    configurations.

    Uses a hash-based cache to skip rebuilding unchanged projects.
    Pass force_rebuild=True to bypass the cache and rebuild everything.
    """
    projects = _discover_pure_cmake_projects(
        package_name, packages_to_ignore, repos_to_ignore
    )
    if not projects:
        return []

    install_prefix = Path(g.script_directory) / install_dir
    vcpkg_parent = _resolve_vcpkg_cache_dir(
        "RAISIN_VCPKG_PARENT_DIR",
        Path(g.script_directory) / ".cache" / "vcpkg",
    )
    vcpkg_installed = _resolve_vcpkg_cache_dir(
        "RAISIN_VCPKG_INSTALLED_DIR",
        Path(g.script_directory) / ".cache" / "vcpkg_installed",
    )

    cache = {} if force_rebuild else _load_build_cache()
    built = set()

    # Exactly one configuration: install_prefix has no build-type component, so building
    # both in one run has the second overwrite the first. Release by default;
    # RAISIN_PURE_CMAKE_TYPE=debug builds the pure CMake dependencies with debug info.
    # Plugins link against whichever is installed -- the vendored projects keep
    # build-type independent library names (GTSAM_BUILD_TYPE_POSTFIXES is forced OFF).
    known_configs = {"debug": ("debug", "Debug"), "release": ("release", "Release")}
    requested = (
        build_type or os.environ.get("RAISIN_PURE_CMAKE_TYPE") or "release"
    ).lower()
    if requested not in known_configs:
        raise SystemExit(
            f"\u274c Unknown pure_cmake build type '{requested}'. "
            "Use 'debug' or 'release'."
        )
    all_configs = [known_configs[requested]]

    print(f"🏗️  Building {len(projects)} pure CMake project(s) into: {install_prefix}")

    for build_type_token, cmake_build_type in all_configs:
        build_root = (
            Path(g.script_directory) / f"cmake-build-{build_type_token}" / "pure_cmake"
        )

        for repo_name, project_name, source_dir, cmake_args in projects:
            cache_key = f"{project_name}_{build_type_token}"
            source_hash = _compute_source_hash(source_dir)
            normalized_cmake_args = [str(arg) for arg in (cmake_args or [])]

            # Check cache - skip if unchanged
            cached = cache.get(cache_key, {})
            if (
                cached.get("hash") == source_hash
                and cached.get("prefix") == str(install_prefix)
                and cached.get("cmake_args", []) == normalized_cmake_args
                and cached.get("raisin_march") == (raisin_march or "")
                and _has_project_cmake_config(install_prefix, project_name)
            ):
                print(f"  -> {project_name} [{cmake_build_type}] (unchanged, skipping)")
                built.add(project_name)
                continue

            # Build required
            build_dir = build_root / project_name
            delete_directory(build_dir)
            print(f"  -> {project_name} (from {repo_name}) [{cmake_build_type}]")

            try:
                _build_single_cmake_project(
                    source_dir,
                    build_dir,
                    cmake_build_type,
                    install_prefix,
                    vcpkg_parent,
                    vcpkg_installed,
                    extra_cmake_args=cmake_args,
                    raisin_march=raisin_march,
                )
                cache[cache_key] = {
                    "hash": source_hash,
                    "prefix": str(install_prefix),
                    "cmake_args": normalized_cmake_args,
                    "raisin_march": raisin_march or "",
                }
                built.add(project_name)
            except subprocess.CalledProcessError as e:
                raise SystemExit(
                    f"❌ Failed to build pure_cmake project '{project_name}' (repo: {repo_name})."
                ) from e

    _save_build_cache(cache)
    return list(built)


def find_git_repos(base_dir):
    """
    Recursively search for directories that contain a .git folder.
    Returns a list of paths that are Git repositories.
    """
    git_repos = []
    for root, dirs, _ in os.walk(base_dir):
        if ".git" in dirs:
            git_repos.append(root)
            # Prevent descending into this repository's subdirectories.
            dirs.clear()
    return git_repos


def get_commit_hash(repo_path):
    """
    Returns the current commit hash (HEAD) for the repository at repo_path.
    Uses the git command-line tool.
    """
    try:
        commit_hash = (
            subprocess.check_output(
                ["git", "-C", repo_path, "rev-parse", "HEAD"], stderr=subprocess.STDOUT
            )
            .decode("utf-8")
            .strip()
        )
        return commit_hash
    except subprocess.CalledProcessError as e:
        print(
            f"❌ Error getting commit hash for {repo_path}:\n{e.output.decode('utf-8')}"
        )
        return None


def read_existing_data(file_path):
    """
    Reads an existing file and returns a dictionary mapping repository names
    to commit hashes.
    """
    data = {}
    if os.path.exists(file_path):
        with open(file_path, "r") as f:
            for line in f:
                parts = line.strip().split()
                if len(parts) >= 2:
                    repo_name = parts[0]
                    commit_hash = parts[1]
                    data[repo_name] = commit_hash
    return data


def write_data(file_path, data):
    """
    Writes the data (a dict of repo names to commit hashes) to the file.
    """
    with open(file_path, "w") as f:
        # Sorted: repositories are discovered in filesystem order, and a package
        # build is named by its zip's hash, so this file must not depend on it.
        for repo, commit in sorted(data.items()):
            f.write(f"{repo} {commit}\n")


def release_record_name(repo, workspace_root):
    """The name a repository is recorded under in release.txt.

    The workspace itself is raisin_master, whatever folder it was checked out
    into: CI checks it out as raisin_integration, raisin_integration@2, test@2,
    and the folder name would make otherwise identical builds differ.
    """
    if os.path.realpath(repo) == os.path.realpath(workspace_root):
        return "raisin_master"
    return os.path.basename(repo)


def deploy_install_packages():
    """Deploy the installed packages into install/, except those built from src/.

    The copy itself is `raisin_ota.runtime_prefix`, shared with the OTA agent.
    What stays here is what only a source build needs: leaving out the packages
    src/ replaces, and collecting each deployed package's generated headers and
    vcpkg dependencies.
    """
    workspace = Path(g.script_directory)
    context = OtaContext(
        workspace=workspace,
        os_type=g.os_type,
        os_version=g.os_version,
        architecture=g.architecture,
    )
    deployed = runtime_prefix.deploy_packages(
        context,
        workspace / "install",
        skip=_packages_built_from_src(workspace, set(get_repos_to_ignore())),
    )
    if not deployed:
        print(
            f"🤷 No installed packages found for the current system ({g.os_type}/{g.os_version}/{g.architecture})."
        )
        return

    print(
        f"🚀 Deployed installed packages for system: {g.os_type}/{g.os_version}/{g.architecture}"
    )
    deployed_targets = set()
    for p in deployed:
        # .../install/{target}/{os}/{os_version}/{arch}/{build_type}
        target_name = p.parents[3].name
        if target_name not in deployed_targets:
            print(f"  -> Deployed target '{target_name}' to: {workspace / 'install'}")
            deployed_targets.add(target_name)

        release_yaml_path = p / "release.yaml"
        if release_yaml_path.is_file():
            try:
                with open(release_yaml_path, "r") as f:
                    release_data = yaml.safe_load(f)
                    # Ensure data was loaded and is a dictionary
                    if release_data and isinstance(release_data, dict):
                        # Safely get the list of dependencies, default to empty list
                        dependencies = release_data.get("vcpkg_dependencies", [])
                        if dependencies and isinstance(dependencies, list):
                            # Use set.update() to add all items from the list
                            g.vcpkg_dependencies.update(dependencies)
            except yaml.YAMLError as ye:
                print(f"    - ⚠️ Warning: Could not parse {release_yaml_path}: {ye}")
            except IOError as ioe:
                print(f"    - ⚠️ Warning: Could not read {release_yaml_path}: {ioe}")

        if (p / "generated").is_dir():
            shutil.copytree(p / "generated", g.generated_dir, dirs_exist_ok=True)

    print(f"\n✅ Successfully deployed {deployed_targets} target(s).")


def _packages_built_from_src(workspace: Path, repos_to_ignore: Set[str]) -> Set[str]:
    """Installed packages that src/ holds a checkout of, unless that repo is ignored."""
    installed = workspace / "release" / "install"
    if not installed.is_dir():
        return set()
    built = set()
    for target in installed.iterdir():
        local_src_dir = workspace / "src" / target.name
        if not local_src_dir.is_dir():
            continue
        repo_name = get_repo_name_from_path(local_src_dir) or target.name
        if target.name not in repos_to_ignore and repo_name not in repos_to_ignore:
            built.add(target.name)
    return built


def _release_archive_dir(target_name: str) -> Optional[Path]:
    """
    Locate a deployed release archive for `target_name`.

    Release archives are laid out per build host tuple. For a cross target we
    only ever read architecture-independent content out of them (IDL text and
    generated headers), so any host tuple will do; prefer this host's.
    """
    root = Path(g.script_directory) / "release" / "install" / target_name
    if not root.is_dir():
        return None
    preferred = root / g.os_type / g.os_version / g.architecture
    candidates = []
    if preferred.is_dir():
        candidates.extend(sorted(p for p in preferred.iterdir() if p.is_dir()))
    candidates.extend(
        sorted(p for p in root.glob("*/*/*/*") if p.is_dir() and p not in candidates)
    )
    for candidate in candidates:
        if (candidate / "messages").is_dir():
            return candidate
    return None


def resolve_sdk_dependencies(target: TargetConfig, packages_to_ignore, repos_to_ignore):
    """Check SDK inputs before deleting outputs; select active source or release IDL."""
    root = Path(g.script_directory)
    ignored = set(packages_to_ignore) | set(repos_to_ignore)
    source_roots = []
    for repository in target.source_repositories:
        source = root / "src" / repository
        if not source.is_dir() or repository in ignored:
            raise TargetConfigError(
                f"{target.platform} SDK requires active source at {source}; "
                "a release package cannot replace this dependency."
            )
        source_roots.append(source)

    interface_sources = {}
    for repository in target.interface_repositories:
        source = root / "src" / repository
        if source.is_dir() and repository not in ignored:
            source_roots.append(source)
            path, kind = source, "source"
        else:
            path, kind = _release_archive_dir(repository), "release"
            if path is None:
                raise TargetConfigError(
                    f"{target.platform} SDK requires {repository}: provide active "
                    f"source at {source} or run `./raisin install {repository}`."
                )
        version = "unknown"
        release_yaml = path / "release.yaml"
        if release_yaml.is_file():
            with open(release_yaml, encoding="utf-8") as stream:
                version = str((yaml.safe_load(stream) or {}).get("version", "unknown"))
        interface_sources[repository] = {
            "kind": kind, "path": str(path), "version": version,
        }

    wanted = set(target.message_packages)
    source_packages = {}
    for source in source_roots:
        for directory, children, _ in os.walk(source):
            children[:] = [name for name in children if name not in ignored and name != ".git"]
            package = Path(directory)
            if package.name in wanted and package.name not in ignored:
                if any((package / kind).is_dir() for kind in ("msg", "srv", "action")):
                    # Core-owned definitions take precedence over message repositories.
                    source_packages.setdefault(package.name, package)

    provided = set(source_packages)
    for info in interface_sources.values():
        if info["kind"] == "release":
            provided.update(package for package in wanted
                            if (Path(info["path"]) / "messages" / package).is_dir())
    missing = sorted(wanted - provided)
    if missing:
        raise TargetConfigError(
            f"message package(s) {missing} required by SDK profile '{target.profile}' "
            "were not found in the selected source/release dependencies."
        )
    return source_packages, interface_sources


def deploy_target_interfaces(target: TargetConfig, install_dir, source_packages, interface_sources):
    """Copy release-only interfaces; active source packages are generated by setup."""
    messages_dest = Path(g.script_directory) / install_dir / "messages"
    generated_dest = Path(g.generated_dir) / "include"
    TARGET_INTERFACE_SOURCES.clear()
    TARGET_INTERFACE_SOURCES.update(interface_sources)
    for name, info in interface_sources.items():
        print(f"  -> interfaces from '{name}' {info['version']} ({info['kind']}: {info['path']})")
        if info["kind"] != "release":
            continue
        archive = Path(info["path"])
        for package in sorted(set(target.message_packages) - source_packages.keys()):
            src_messages = archive / "messages" / package
            if src_messages.is_dir():
                shutil.copytree(
                    src_messages, messages_dest / package, dirs_exist_ok=True
                )
            src_generated = archive / "generated" / "include" / package
            if src_generated.is_dir():
                shutil.copytree(
                    src_generated, generated_dest / package, dirs_exist_ok=True
                )


QUOTED_INCLUDE = re.compile(r'^[ \t]*#[ \t]*include[ \t]*"([^"]+)"', re.MULTILINE)


def collect_extra_headers(target: TargetConfig) -> Dict[str, Path]:
    """
    Resolve the profile's `extra_headers` and the headers they include with
    `#include "..."` from the same include directory, so that a new include there
    needs no profile change. Includes found elsewhere (generated message headers)
    are left to whatever provides them.

    Returns:
        dict: include path (e.g. 'raisin_util/time.hpp') -> source file.
    """
    headers = {}
    for relative, source in sorted(target.extra_headers.items()):
        source_path = Path(g.script_directory) / source
        if not source_path.is_file():
            raise SystemExit(
                f"❌ profile '{target.profile}' extra header '{relative}' not found "
                f"at {source_path}"
            )
        headers[relative] = source_path

    pending = list(headers.items())
    while pending:
        relative, source_path = pending.pop()
        include_root = source_path.parents[len(Path(relative).parts) - 1]
        text = source_path.read_text(encoding="utf-8", errors="replace")
        for included in QUOTED_INCLUDE.findall(text):
            candidate = include_root / included
            if included not in headers and candidate.is_file():
                headers[included] = candidate
                pending.append((included, candidate))
    return headers


def copy_extra_headers(target: TargetConfig) -> None:
    """
    Install header-only files from packages that cannot be built for the target
    (declared as `extra_headers` in the profile), with the headers they include.
    """
    dest_root = Path(g.generated_dir) / "include"
    for relative, source_path in sorted(collect_extra_headers(target).items()):
        destination = dest_root / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source_path, destination)
        declared = relative in target.extra_headers
        print(f"  -> extra header {relative}" + ("" if declared else " (included)"))


def collect_src_vcpkg_dependencies(repos_to_ignore=None):
    """
    Scans subdirectories in '{g.script_directory}/src' for 'release.yaml' files.

    For each 'release.yaml' found, it reads the file and checks for a
    'vcpkg_dependencies' node. If the node exists, its contents (a list of
    strings) are merged into a master set to collect all unique dependencies.

    Returns:
        set: A set containing all unique vcpkg dependency strings found.
    """
    src_path = Path(g.script_directory) / "src"
    repo_ignore_set = set(repos_to_ignore or [])
    if not src_path.is_dir():
        print(f"🤷 Source directory not found at: {src_path}")
        return

    print(f"🔍 Scanning for vcpkg dependencies in: {src_path}")

    # Iterate over each item in the 'src' directory
    for project_dir in src_path.iterdir():
        # Process only if the item is a directory
        if not project_dir.is_dir():
            continue
        if repo_ignore_set:
            repo_name = get_repo_name_from_path(project_dir)
            if repo_name and repo_name in repo_ignore_set:
                continue

        release_yaml_path = project_dir / "release.yaml"

        # Check if 'release.yaml' exists in the subdirectory
        if release_yaml_path.is_file():
            try:
                with open(release_yaml_path, "r") as f:
                    release_data = yaml.safe_load(f)

                    # Ensure data was loaded and is a dictionary
                    if release_data and isinstance(release_data, dict):
                        # Safely get the list of dependencies, defaulting to an empty list
                        dependencies = release_data.get("vcpkg_dependencies", [])

                        if dependencies and isinstance(dependencies, list):
                            print(
                                f"  -> Found {len(dependencies)} dependencies in '{project_dir.name}'"
                            )
                            # Merge the found dependencies into the main set
                            g.vcpkg_dependencies.update(dependencies)

            except yaml.YAMLError as e:
                print(f"  -> ⚠️ Error parsing YAML in '{project_dir.name}': {e}")
            except IOError as e:
                print(f"  -> ⚠️ Error reading file in '{project_dir.name}': {e}")

    return


def generate_vcpkg_json():
    """
    Reads a vcpkg.json template, replaces a placeholder with dependencies,
    and saves the new file.

    Args:
        g.script_directory (str): The absolute path to the script's directory.
        g.vcpkg_dependencies (set): A set of strings representing vcpkg package names.
    """
    # Define the template and output file paths
    script_path = Path(g.script_directory)
    template_path = script_path / "templates" / "vcpkg.json"
    output_path = script_path / "vcpkg.json"

    # --- 1. Format the dependencies ---
    # Convert the set of dependencies into a single, comma-separated string
    # where each item is enclosed in double quotes.
    # e.g., {'fmt', 'spdlog'} -> '"fmt", "spdlog"'
    deps_string = ", ".join(f'"{dep}"' for dep in sorted(list(g.vcpkg_dependencies)))

    try:
        # --- 2. Read the template file ---
        print(f"Reading template from: {template_path}")
        with open(template_path, "r", encoding="utf-8") as f:
            template_content = f.read()

        # --- 3. Replace the placeholder ---
        new_content = template_content.replace("@@DEP@@", deps_string)

        # --- 4. Write to the output file ---
        # Using "w" mode will create the file or overwrite it if it already exists.
        print(f"Writing new vcpkg.json to: {output_path}")
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(new_content)

        print("✅ Successfully generated vcpkg.json.")

    except FileNotFoundError:
        print(f"❌ Error: Template file not found at {template_path}")
    except Exception as e:
        print(f"An unexpected error occurred: {e}")


def _print_lfs_repo_lines(affected, unreadable):
    for repo_name, pointers in affected:
        preview = ", ".join(pointers[:3])
        if len(pointers) > 3:
            preview += ", ..."
        print(f"  - {repo_name}: {len(pointers)} file(s) [{preview}]")
    for repo_name, reason in unreadable:
        print(f"  - {repo_name}: could not be scanned ({reason})")


def setup_source_repositories(target: TargetConfig, package_name, interface_sources=None):
    """Return the src/ repositories a setup call reads, or None for all of them.

    An SDK target reads its source repositories, the interface repositories
    taken from active source, and the repositories its extra headers come from.
    A per-package setup reads the repository that package lives in.
    """
    if target.is_cross:
        repos = set(target.source_repositories)
        repos.update(name for name, info in (interface_sources or {}).items()
                     if info["kind"] == "source")
        for source in target.extra_headers.values():
            parts = Path(source).parts
            if len(parts) > 1 and parts[0] == "src":
                repos.add(parts[1])
        return repos
    if package_name:
        return {Path(package_name).parts[0]}
    return None


def guard_src_repo_lfs_assets(repos=None):
    """Stop before anything is wiped when a source repo still holds LFS pointers.

    Every later stage succeeds on a pointer stub -- configure, build and install
    all copy the 130-byte text file without complaint -- so the first sign of
    trouble is a parser failing at runtime, hours later and far from the cause.

    repos names the source repositories this setup reads; None means all of
    them. A host build needs all of them, because resource, config and scripts
    directories are copied into the install tree for every package found under
    src/, whatever is being built.
    """
    affected, unreadable = find_repos_with_lfs_pointers(
        g.script_directory, get_repos_to_ignore(), repos
    )
    if not affected and not unreadable:
        return

    print("\u274c Error: Git LFS assets are not downloaded; they are still pointer files.")
    _print_lfs_repo_lines(affected, unreadable)
    print("  git-lfs comes with 'sudo bash install_system_deps.sh'.")
    print("  Once it is installed, run in each repository above:")
    print("    git lfs install --local && git lfs fetch && git lfs checkout")
    sys.exit(1)


def setup(
    package_name="",
    build_type="",
    build_dir="",
    build_test_enabled=None,
    raisin_march: Optional[str] = None,
    target: Optional[TargetConfig] = None,
    package_source_dir: Optional[Union[str, Path]] = None,
):
    """
    setup function to find project directories, msg, and srv files and generate message and service files.

    Args:
        package_name: Name of specific package to setup (empty for all)
        build_type: Build type (Debug/Release)
        build_dir: Build directory path
        build_test_enabled: Whether to build tests
        raisin_march: Optional CPU target override for pure-CMake dependencies
        target: Build target (commands.sdk_target_config.TargetConfig). Defaults to
            the build host. SDK targets prepare their own headers and install
            prefix; build_sdk owns their CMake generation.

    Returns:
        Discovered project directories, for SDK CMake generation by the caller.
    """

    if target is None:
        target = TargetConfig.host()
    cross = target.is_cross

    check_supported_architecture()  # build host, not the target
    if raisin_march is None:
        raisin_march = target.march or os.environ.get(
            "RAISIN_MARCH", get_default_portable_march()
        )

    g.generated_dir = str(target.generated_dir())

    if cross:
        src_dir = "src"
        install_dir = str(target.install_dir())
        packages_allowed = set(target.packages) | set(target.message_packages)
    elif package_name == "":
        if package_source_dir is not None:
            raise ValueError("package_source_dir requires package_name")
        src_dir = "src"
        install_dir = "install"
        packages_allowed = None
    else:
        source_root = (Path(g.script_directory) / "src").resolve()
        if package_source_dir is None:
            source_reference = package_name
        else:
            candidate = Path(package_source_dir)
            if not candidate.is_absolute():
                candidate = Path(g.script_directory) / candidate
            candidate = candidate.resolve()
            try:
                source_reference = candidate.relative_to(source_root).as_posix()
            except ValueError as exc:
                raise ValueError(
                    "package_source_dir must stay inside the source directory"
                ) from exc
            if candidate.name != package_name or not candidate.is_dir():
                raise ValueError(
                    "package_source_dir must be an existing package directory "
                    "whose name matches package_name"
                )
        src_dir = "src/" + source_reference
        install_dir = f"release/install/{package_name}/{g.os_type}/{g.os_version}/{g.architecture}/{build_type}"
        packages_allowed = None

    packages_to_ignore = get_packages_to_ignore()
    repos_to_ignore = get_repos_to_ignore()
    if cross:
        source_packages, interface_sources = resolve_sdk_dependencies(
            target, packages_to_ignore, repos_to_ignore
        )
    package_source_reference = (
        source_reference if not cross and package_name else package_name
    )
    guard_src_repo_lfs_assets(
        setup_source_repositories(
            target,
            package_source_reference,
            interface_sources if cross else None,
        )
    )

    delete_directory(g.generated_dir)  # Delete the whole 'include' directory
    delete_directory(Path(g.script_directory) / install_dir)
    os.makedirs(Path(g.script_directory) / install_dir, exist_ok=True)

    if build_dir:
        os.makedirs(build_dir, exist_ok=True)

    if cross:
        deploy_target_interfaces(target, install_dir, source_packages, interface_sources)
    else:
        deploy_install_packages()

        guard_src_repo_release_yaml_dependencies(packages_to_ignore, repos_to_ignore)

        pure_cmake_built = build_pure_cmake_projects(
            install_dir,
            build_type,
            package_source_reference,
            packages_to_ignore,
            repos_to_ignore,
            raisin_march=raisin_march,
        )
        if pure_cmake_built:
            packages_to_ignore = list(
                dict.fromkeys(list(packages_to_ignore) + pure_cmake_built)
            )
    _print_ignore_lists(packages_to_ignore, repos_to_ignore)
    if cross:
        click.echo(f"🎯 target: {target.slug} (profile '{target.profile}')")
        click.echo(f"📦 packages: {', '.join(sorted(packages_allowed))}")

    if cross:
        interface_dirs = [str(path) for path in source_packages.values()]
        interface_repos_to_ignore = repos_to_ignore
    elif package_name:
        # Package publishing generates headers for every interface in the workspace, as a
        # workspace build does: this package's own messages include the ones they use from other
        # repositories (std_msgs, geometry_msgs, ...), so those headers must exist to build it.
        # Only this package's own interfaces go into its archive (see below). A
        # repository can be excluded from the aggregate workspace build while still being the
        # source of the package being published (for example, raisin_ros2_messages): keep it
        # excluded from CMake discovery above, but read its interface definitions here.
        interface_dirs = ["src"]
        source_repo = get_repo_name_from_path(Path(g.script_directory) / src_dir)
        interface_repos_to_ignore = [
            repo for repo in repos_to_ignore if repo != source_repo
        ]
    else:
        interface_dirs = ["src"]
        interface_repos_to_ignore = repos_to_ignore
    action_files = find_interface_files(
        interface_dirs, ["action"], packages_to_ignore,
        interface_repos_to_ignore, packages_allowed
    )[0]

    project_dirs = [f"src/{name}" for name in target.source_repositories] if cross else [src_dir]
    project_directories = find_project_directories(
        project_dirs, install_dir, packages_to_ignore, repos_to_ignore,
        set(target.packages) if cross else packages_allowed,
    )
    runtime_prefix.make_scripts_executable(Path(g.script_directory) / install_dir)

    # Track only outputs generated during this invocation for a package publish.
    # The shared temp tree may contain older actions from the same ROS package.
    generated_msgs, generated_srvs = [], []
    for action_file in action_files:
        generated = create_action_file(action_file, Path(action_file).parent.parent)
        if generated:
            generated_msgs.extend(generated[0])
            generated_srvs.extend(generated[1])

    if cross:
        temp_dirs = [f"temp/{name}" for name in source_packages]
    elif package_name:
        temp_dirs = []
    else:
        temp_dirs = ["temp"]
    msg_files, srv_files = find_interface_files(
        interface_dirs + temp_dirs, ["msg", "srv"], packages_to_ignore,
        interface_repos_to_ignore,
        packages_allowed
    )
    if package_name and not cross:
        msg_files.extend(generated_msgs)
        srv_files.extend(generated_srvs)

    # Handle .msg files
    # A cross build reads its own target's messages; a package build's install_dir was just
    # emptied, so it reads the workspace install like a plain build.
    installed = Path(g.script_directory) / (install_dir if cross else "install") / "messages"
    msg_index = {(p.parent.parent.name, p.stem): str(p) for p in installed.glob("*/msg/*.msg")}
    msg_index.update({(Path(f).parent.parent.name, Path(f).stem): f for f in msg_files})
    for msg_file in msg_files:
        create_message_file(msg_file, Path(msg_file).parent.parent, msg_index)

    # Handle .srv files
    for srv_file in srv_files:
        create_service_file(srv_file, Path(srv_file).parent.parent, msg_index)

    # Every interface above has a header to build against. The install carries the definitions
    # of the interface packages it defines: in a package publish those under its own source (an
    # action's generated messages belong to the action's package), otherwise all of them.
    definitions = action_files + msg_files + srv_files
    # What CMake installs and setup copies as the package's generated headers. A package
    # publish stages its own subset there (see stage_own_generated_headers) once generation
    # is complete; everything else installs the whole generated tree, as before.
    archive_generated_dir = None
    if package_name and not cross:
        archive_generated_dir = (
            Path(build_dir) if build_dir else Path(g.generated_dir).parent / "release" / "build"
        ) / "archive_generated" / package_name
        own_source = (Path(g.script_directory) / src_dir).resolve()
        own_packages = {
            interface_package(definition) for definition in definitions
            if Path(definition).resolve().is_relative_to(own_source)
        }
        definitions = [d for d in definitions if interface_package(d) in own_packages]
    install_interface_definitions(definitions, install_dir)

    # SDK CMake generation belongs to build_sdk and its platform templates.
    if not cross:
        update_cmake_file(
            project_directories,
            build_dir,
            bool(build_test_enabled),
            **(
                {"generated_install_dir": (archive_generated_dir / "include").as_posix()}
                if archive_generated_dir
                else {}
            ),
        )

    if package_name == "" and not cross:  # this means we are not in the release mode
        runtime_prefix.copy_device_resources(Path(g.script_directory) / install_dir, Path.home())

    if cross:
        copy_extra_headers(target)

    os.makedirs(os.path.join(g.generated_dir, "include"), exist_ok=True)
    shutil.copy(
        os.path.join(g.script_directory, "templates", "raisin_serialization_base.hpp"),
        os.path.join(g.generated_dir, "include"),
    )

    # create release tag
    install_release_file = Path(g.script_directory) / "install" / "release.txt"

    # Read existing data if the file already exists. A cross prefix starts empty
    # so it never inherits the host workspace's revisions.
    existing_data = {} if cross else read_existing_data(install_release_file)
    output_file = Path(g.script_directory) / install_dir / "release.txt"

    # Find Git repositories under the base directory.
    git_repos = find_git_repos(g.script_directory + "/src")
    git_repos.append(g.script_directory)
    new_data = {}

    if not git_repos:
        print("No Git repositories found.")
    else:
        for repo in git_repos:
            commit_hash = get_commit_hash(repo)
            if commit_hash:
                repo_name = release_record_name(repo, g.script_directory)
                new_data[repo_name] = commit_hash
                print(f"✅ Found {repo_name}: {commit_hash}")

    # Merge: New data overwrites any duplicate repository names in existing data.
    merged_data = existing_data.copy()
    merged_data.update(new_data)

    # Write the merged result to the output file.
    write_data(output_file, merged_data)
    print(f"💾 Wrote git hash file: {output_file}")

    # copy raisin serialization base
    src_file = os.path.join(
        g.script_directory, "templates", "raisin_serialization_base.hpp"
    )
    dest_dir = os.path.join(g.generated_dir, "include")

    os.makedirs(dest_dir, exist_ok=True)  # Ensure destination directory exists
    shutil.copy2(src_file, dest_dir)

    os.makedirs(Path(g.script_directory) / "install", exist_ok=True)

    # install generated files
    generated_to_install = Path(g.generated_dir)
    if archive_generated_dir:
        stage_own_generated_headers(
            g.generated_dir, definitions, own_source, archive_generated_dir
        )
        generated_to_install = archive_generated_dir
    shutil.copytree(
        generated_to_install,
        Path(g.script_directory) / install_dir / "generated",
        dirs_exist_ok=True,
    )

    if not cross:
        collect_src_vcpkg_dependencies(repos_to_ignore)
        generate_vcpkg_json()
    click.secho("✅ Setup finished successfully.", fg="green")
    return project_directories
