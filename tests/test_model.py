"""The parts that need no child process."""

import socket

import pytest

from rebindproof import diagnose, scenarios
from rebindproof.runner import Report, Runner, Target, TargetError, route_key
from rebindproof.servers import EventLog, Listener, require_loopback

PUBLIC, HOST = scenarios.PUBLIC, scenarios.DEFAULT_HOST


def lookup(n, *answers, name=HOST):
    return {"e": "lookup", "name": name, "n": n, "answers": list(answers)}


def connect(address, to="canary"):
    return {"e": "connect", "addr": address, "to": to}


REDIRECT = {"e": "request", "at": "public", "location": "http://127.0.0.1/"}


@pytest.mark.parametrize(
    ("events", "cause"),
    [
        ([lookup(1, PUBLIC), lookup(2, "127.0.0.1"), connect("127.0.0.1")], "answer-changed"),
        ([lookup(1, "127.0.0.1"), lookup(2, PUBLIC), connect("127.0.0.1")], "answer-changed"),
        ([lookup(1, PUBLIC, "127.0.0.1"), connect("127.0.0.1")], "mixed-answer"),
        # An A-only lookup before a full one: the answer did not change, half of it was not looked at.
        ([lookup(1, PUBLIC), lookup(2, "::1", PUBLIC), connect("::1")], "mixed-answer"),
        ([lookup(1, "::ffff:127.0.0.1"), connect("::ffff:7f00:1")], "internal-accepted"),
        ([connect("127.0.0.1")], "internal-accepted"),
        (
            [lookup(1, PUBLIC), connect(PUBLIC, "public"), REDIRECT, connect("127.0.0.1")],
            "redirect-unchecked",
        ),
        (
            [lookup(1, PUBLIC), REDIRECT, lookup(1, "10.0.0.5", name="intranet"), connect("10.0.0.5")],
            "redirect-unchecked",
        ),
    ],
)
def test_cause_is_read_from_the_order_of_events(events, cause):
    found, text, fix = diagnose.explain(events)
    assert found == cause
    assert events[-1]["addr"] in text
    assert fix == diagnose.FIX[cause]


def test_sweep_covers_every_position_between_the_lookups():
    flow = scenarios.flows(HOST)[1]
    ids = [s.id.rsplit("/", 1)[1] for s in scenarios.sweep(flow, HOST, 4)]
    assert ids == ["at-1-once", "at-2", "at-2-once", "at-3", "at-3-once", "at-4"]


def test_a_single_lookup_still_gets_one_changed_answer():
    flow = scenarios.flows(HOST)[1]
    (only,) = [s for s in scenarios.sweep(flow, HOST, 1) if s.id.endswith("at-2")]
    assert only.names[HOST] == [[PUBLIC], ["127.0.0.1"]]


def test_the_swept_name_is_the_redirect_target():
    flow = next(f for f in scenarios.flows("a.example.org") if f.id == "redirect-other")
    changed = scenarios.sweep(flow, "a.example.org", 2)[-1]
    assert changed.names["a.example.org"] == [[PUBLIC]]
    assert ["127.0.0.1"] in changed.names["cdn.example.org"]


def test_scenario_ids_are_unique():
    ids = [s.id for s in scenarios.fixed(HOST)]
    ids += [s.id for f in scenarios.flows(HOST) for s in scenarios.sweep(f, HOST, 5)]
    assert len(ids) == len(set(ids))


@pytest.mark.parametrize(
    "host", ["0.0.0.0", "192.168.1.4", "8.8.8.8", "::", "::1", "localhost", "evil.example", ""]
)
def test_only_loopback_may_be_listened_on(host):
    with pytest.raises(ValueError, match="refusing"):
        require_loopback(host)
    with pytest.raises(ValueError, match="refusing"):
        Runner(Target.command(["true", "{url}"]), listen=host)


def test_route_keys_keep_ipv4_and_mapped_ipv6_apart():
    assert route_key("127.0.0.1") != route_key("::ffff:127.0.0.1")
    assert route_key("::ffff:127.0.0.1") == route_key("::ffff:7f00:1")


@pytest.mark.parametrize("spec", ["fetch", "file.py:fetch", ":fetch", "module:"])
def test_bad_python_target(spec):
    with pytest.raises(TargetError):
        Target.python(spec)


def test_command_needs_a_place_for_the_url():
    with pytest.raises(TargetError, match="url"):
        Target.command(["node", "x.js"])


def test_empty_report_is_not_a_leak():
    assert Report("x", []).exit_code == 0


def test_canary_counts_bytes_that_are_not_http(tmp_path):
    log = EventLog(str(tmp_path / "log"))
    canary = Listener("canary", "127.0.0.1", scenarios.Site(), log)
    try:
        with socket.create_connection(("127.0.0.1", canary.port)) as sock:
            sock.sendall(b"\x16\x03\x01\x02\x00\x01\x00\r\n")
        with socket.create_connection(("127.0.0.1", canary.port)):
            pass  # connects and leaves
        canary.settle(2)
    finally:
        canary.stop()
    assert [e["line"] for e in log.read()] == ["not HTTP"]
    assert canary.accepted == canary.finished == 2
    log.close()
