from pathlib import Path

from commands import setup as setup_commands


def test_same_package_fixed_size_message_array_includes_its_header(tmp_path, monkeypatch):
    msg_dir = tmp_path / "shapes" / "msg"
    msg_dir.mkdir(parents=True)
    (msg_dir / "Point.msg").write_text("float64 x\n")
    (msg_dir / "Triangle.msg").write_text("Point[3] corners\n")
    monkeypatch.setattr(setup_commands.g, "script_directory", str(Path(__file__).parent))
    monkeypatch.setattr(setup_commands.g, "generated_dir", str(tmp_path / "generated"))

    setup_commands.create_message_file(str(msg_dir / "Triangle.msg"), msg_dir.parent)

    header = next((tmp_path / "generated").rglob("triangle.hpp")).read_text()
    assert '#include "../../shapes/msg/point.hpp"' in header
