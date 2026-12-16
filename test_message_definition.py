import hashlib
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from commands import setup as setup_commands


def write(root, package, name, text):
    path = root / package / "msg" / f"{name}.msg"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


@pytest.fixture
def messages(tmp_path):
    write(tmp_path, "shapes", "Point", "float64 x\n")
    write(tmp_path, "other", "Header", "int32 seq\n")
    shape = write(
        tmp_path, "shapes", "Shape",
        "# outline\n"
        "Point[3]  corners   # three\n"
        "Point[] path\n"
        "other/Header h\n"
        "string<=8 name\n"
        'string TAG="@@MEMBERS@@  é"\n',
    )
    index = {(p.parent.parent.name, p.stem): str(p) for p in tmp_path.glob("*/msg/*.msg")}
    return tmp_path, shape, index


def test_definition_appends_each_nested_message_once(messages):
    _, shape, index = messages
    definition, digest = setup_commands.message_definition(str(shape), "shapes", index)

    assert definition.splitlines()[:2] == ["Point[3] corners", "Point[] path"]
    assert definition.count("MSG: shapes/Point\nfloat64 x\n") == 1
    assert "MSG: other/Header\nint32 seq\n" in definition
    assert 'string TAG="@@MEMBERS@@  é"' in definition
    hashed = f"raisin serialization {setup_commands.SERIALIZATION_FORMAT}\n{definition}"
    assert digest == hashlib.sha256(hashed.encode("utf-8")).hexdigest()


def test_missing_nested_definition_fails_generation(messages):
    root, _, index = messages
    broken = write(root, "shapes", "Broken", "gone/Missing m\n")

    with pytest.raises(RuntimeError, match="no gone/msg/Missing.msg"):
        setup_commands.message_definition(str(broken), "shapes", index)


def test_service_parts_carry_their_own_definition_hash(messages, monkeypatch):
    root, _, index = messages
    monkeypatch.setattr(setup_commands.g, "script_directory", str(Path(__file__).parent))
    monkeypatch.setattr(setup_commands.g, "generated_dir", str(root / "generated"))
    srv = root / "shapes" / "srv" / "Measure.srv"
    srv.parent.mkdir(parents=True)

    def hashes(response):
        srv.write_text(f"Point target\n---\n{response}\n", encoding="utf-8")
        setup_commands.create_service_file(str(srv), srv.parent.parent, index)
        header = next((root / "generated").rglob("measure.hpp")).read_text()
        return re.findall(r'getDefinitionHash\(\) \{\s*return "([0-9a-f]{64})";', header)

    request, response = hashes("float64 length")
    request_again, response_changed = hashes("float32 length")
    _, expected = setup_commands.definition_text(["Point target"], "x", "shapes", set(), index)
    assert request == request_again == expected
    assert response != response_changed
    assert request != response


def test_service_definition_keeps_placeholder_text(messages, monkeypatch):
    root, _, index = messages
    monkeypatch.setattr(setup_commands.g, "script_directory", str(Path(__file__).parent))
    monkeypatch.setattr(setup_commands.g, "generated_dir", str(root / "generated"))
    srv = root / "shapes" / "srv" / "Tag.srv"
    srv.parent.mkdir(parents=True)
    srv.write_text('string NOTE="@@INCLUDE_PATH@@"\n---\nbool ok\n', encoding="utf-8")
    setup_commands.create_service_file(str(srv), srv.parent.parent, index)
    header = next((root / "generated").rglob("tag.hpp")).read_text()
    definition, _ = setup_commands.definition_text(
        ['string NOTE="@@INCLUDE_PATH@@"', ""], "x", "shapes", set(), index)
    assert setup_commands.cpp_bytes_literal(definition) in header


@pytest.mark.skipif(shutil.which("g++") is None, reason="needs g++")
def test_generated_header_returns_the_definition_bytes(messages, monkeypatch):
    root, shape, index = messages
    monkeypatch.setattr(setup_commands.g, "script_directory", str(Path(__file__).parent))
    monkeypatch.setattr(setup_commands.g, "generated_dir", str(root / "generated"))
    definition, digest = setup_commands.message_definition(str(shape), "shapes", index)

    setup_commands.create_message_file(str(shape), shape.parent.parent, index)

    header = next((root / "generated").rglob("shape.hpp")).read_text()
    literal = header.split("getDefinition() {", 1)[1].split("return", 1)[1].split(";", 1)[0]
    program = root / "print.cpp"
    program.write_text(
        "#include <cstdio>\n#include <cstring>\n"
        f"int main() {{ const char* d = {literal}; fwrite(d, 1, strlen(d), stdout); }}\n"
    )
    subprocess.run(["g++", str(program), "-o", str(root / "print")], check=True)
    printed = subprocess.run([str(root / "print")], capture_output=True, check=True).stdout
    assert printed == definition.encode("utf-8")
    assert f'return "{digest}";' in header


@pytest.fixture
def every_kind(tmp_path, monkeypatch):
    monkeypatch.setattr(setup_commands.g, "script_directory", str(Path(__file__).parent))
    monkeypatch.setattr(setup_commands.g, "generated_dir", str(tmp_path / "generated"))
    write(tmp_path, "shapes", "Point", "float64 x\n")
    write(tmp_path, "other", "Pose", "float64 yaw\n")
    write(tmp_path, "std_msgs", "Header", "uint32 seq\n")
    write(tmp_path, "shapes", "Header", "uint8 own\n")
    kinds = write(
        tmp_path, "shapes", "Kinds",
        "std_msgs/Header header\n"
        "Header local_header\n"
        "bool flag\n"
        "int8 a\nuint8 b\nint16 c\nuint16 d\nint32 e\nuint32 f\nint64 g\nuint64 h\n"
        "float32 i\nfloat64 j  # metres\n"
        "string name\n"
        "string<=8 short_name\n"
        "int32 LIMIT=7\n"
        "string TAG = \"x\"\n"
        "int32 count 3\n"
        "float64 maxSpeed\n"
        "string quoted \"a b\"\n"
        "int32[<=4] few\n"
        "wstring wide\n"
        "float64[3] triple\n"
        "uint8[] bytes\n"
        "Point point\n"
        "Point[2] corners\n"
        "Point[] path\n"
        "other/Pose pose\n"
        "other/Pose[] poses\n",
    )
    index = {(p.parent.parent.name, p.stem): str(p) for p in tmp_path.glob("*/msg/*.msg")}
    return tmp_path, kinds, index


def test_definition_fields_match_generated_members(every_kind):
    root, kinds, index = every_kind
    definition, _ = setup_commands.message_definition(str(kinds), "shapes", index)

    setup_commands.create_message_file(str(kinds), kinds.parent.parent, index)

    header = next((root / "generated").rglob("kinds.hpp")).read_text()
    members = re.findall(r"using _(\w+)_type = (.+?);", header)
    own = definition.split("=" * 80, 1)[0].splitlines()
    fields = [line.split()[:2] for line in own if "=" not in line.split(None, 1)[1]]
    expected_cpp = {
        "std_msgs/Header": "std_msgs::msg::Header", "Header": "shapes::msg::Header", "bool": "bool",
        "int8": "int8_t", "uint8": "uint8_t", "int16": "int16_t", "uint16": "uint16_t",
        "int32": "int32_t", "uint32": "uint32_t", "int64": "int64_t", "uint64": "uint64_t",
        "float32": "float", "float64": "double",
        "string": "std::string", "string<=8": "std::string", "wstring": "std::u16string",
        "int32[<=4]": "std::vector<int32_t>",
        "float64[3]": "std::array<double, 3>", "uint8[]": "std::vector<uint8_t>",
        "Point": "shapes::msg::Point", "Point[2]": "std::array<shapes::msg::Point, 2>",
        "Point[]": "std::vector<shapes::msg::Point>",
        "other/Pose": "other::msg::Pose", "other/Pose[]": "std::vector<other::msg::Pose>",
    }

    cpp_name = {"maxSpeed": "max_speed"}
    assert [name for name, _ in members] == [cpp_name.get(name, name) for _, name in fields]
    assert "string quoted" not in definition
    assert [cpp for _, cpp in members] == [expected_cpp[kind] for kind, _ in fields]
    used = {f"{package}/{name}" for package, name in re.findall(r"(\w+)::msg::(\w+)", header)}
    assert set(re.findall(r"^MSG: (\S+)$", definition, re.M)) == used - {"shapes/Kinds"}
