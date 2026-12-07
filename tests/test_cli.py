import io
import json
import logging

import yaml

from irohn_gate.cli import configure_logging
from irohn_gate.kubeconfig import kubeconfig


def test_kubeconfig_round_trips_awkward_names() -> None:
    # A hand-built template breaks on names like these. A YAML dump quotes them.
    for name in ("plain", "a: b", "x'y\"z", "# not a comment", "yes", "123", "multi\nline"):
        config = yaml.safe_load(kubeconfig("127.0.0.1:8001", name))
        assert config["current-context"] == name
        assert config["clusters"][0]["name"] == name
        assert config["contexts"][0]["context"] == {"cluster": name, "user": name}
        assert config["clusters"][0]["cluster"]["server"] == "http://127.0.0.1:8001"
        assert config["users"][0]["user"] == {}


def test_json_logs_are_one_object_per_line_with_extra_fields() -> None:
    stream = io.StringIO()
    configure_logging("json", verbose=False, stream=stream)
    logging.getLogger("irohn_gate.proxy").info(
        "access client=%s", "alice", extra={"client": "alice", "status": 200, "bytes_down": 12}
    )
    logging.getLogger("irohn_gate.gateway").warning("rejected peer %s", "ab12cd34")
    lines = stream.getvalue().strip().splitlines()
    assert len(lines) == 2
    first, second = (json.loads(line) for line in lines)
    assert first["client"] == "alice" and first["status"] == 200 and first["bytes_down"] == 12
    assert first["level"] == "INFO" and first["logger"] == "irohn_gate.proxy"
    assert "time" in first
    assert second["level"] == "WARNING" and second["message"] == "rejected peer ab12cd34"


def test_text_logs_stay_readable() -> None:
    stream = io.StringIO()
    configure_logging("text", verbose=False, stream=stream)
    logging.getLogger("x").info("hello %s", "world")
    assert "INFO x: hello world" in stream.getvalue()
