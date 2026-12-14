import hashlib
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
        'string TAG="@@MEMBERS@@  é"\n'
        "gone/Missing m\n",
    )
    index = {(p.parent.parent.name, p.stem): str(p) for p in tmp_path.glob("*/msg/*.msg")}
    return tmp_path, shape, index


def test_definition_appends_each_nested_message_once(messages, capsys):
    _, shape, index = messages
    definition, digest = setup_commands.message_definition(str(shape), "shapes", index)

    assert definition.splitlines()[:2] == ["Point[3] corners", "Point[] path"]
    assert definition.count("MSG: shapes/Point\nfloat64 x\n") == 1
    assert "MSG: other/Header\nint32 seq\n" in definition
    assert 'string TAG="@@MEMBERS@@  é"' in definition
    assert "MSG: gone/Missing\n(definition unavailable)\n" in definition
    assert "gone/Missing not found" in capsys.readouterr().out
    assert digest == hashlib.sha256(definition.encode("utf-8")).hexdigest()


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
