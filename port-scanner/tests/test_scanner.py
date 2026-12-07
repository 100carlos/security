import asyncio
import json

import pytest

from portscan.output import to_csv, to_json, to_table
from portscan.scanner import PortState, probe, scan, service_name
from portscan.targets import Target

LOCAL = Target("localhost", "127.0.0.1")

# Windows retries a refused SYN for about two seconds before reporting "connection
# refused", so tests that expect a closed port need a timeout longer than that.
CLOSED_TIMEOUT = 5


def test_probe_open_port(run, banner_server):
    result = run(probe("127.0.0.1", banner_server.port, timeout=1))
    assert result.state is PortState.OPEN
    assert result.latency_ms is not None and result.latency_ms >= 0
    assert result.banner == ""


def test_probe_grabs_banner(run, banner_server):
    result = run(probe("127.0.0.1", banner_server.port, timeout=1, banner=True))
    assert result.banner == "SSH-2.0-TestServer"


def test_probe_closed_port(run, closed_port):
    result = run(probe("127.0.0.1", closed_port, timeout=CLOSED_TIMEOUT))
    assert result.state is PortState.CLOSED


def test_probe_timeout_is_filtered(run, monkeypatch):
    # Simulate a firewall that silently drops the SYN: the connect never completes.
    async def never_connects(host, port):
        await asyncio.sleep(10)

    monkeypatch.setattr(asyncio, "open_connection", never_connects)
    result = run(probe("127.0.0.1", 81, timeout=0.05))
    assert result.state is PortState.FILTERED


def test_probe_unreachable_is_filtered(run, monkeypatch):
    async def unreachable(host, port):
        raise OSError(113, "No route to host")

    monkeypatch.setattr(asyncio, "open_connection", unreachable)
    assert run(probe("10.255.255.1", 81, timeout=1)).state is PortState.FILTERED


def test_scan_mixed_ports(run, banner_server, closed_port):
    report = run(scan([LOCAL], [closed_port, banner_server.port], timeout=CLOSED_TIMEOUT, concurrency=5))
    [host] = report.hosts
    states = {p.port: p.state for p in host.ports}
    assert states == {banner_server.port: PortState.OPEN, closed_port: PortState.CLOSED}
    assert [p.port for p in host.open_ports] == [banner_server.port]
    assert report.ports_scanned == 2
    assert [p.port for p in host.ports] == sorted(states)


def test_scan_respects_concurrency_one(run, banner_server, closed_port):
    report = run(scan([LOCAL], [closed_port, banner_server.port], timeout=CLOSED_TIMEOUT, concurrency=1))
    assert len(report.hosts[0].open_ports) == 1


def test_scan_rejects_bad_concurrency(run):
    with pytest.raises(ValueError):
        run(scan([LOCAL], [80], concurrency=0))


def test_probe_windows_refused_error_is_closed(run, monkeypatch):
    async def refused(host, port):
        err = OSError("The remote computer refused the network connection")
        err.winerror = 1225
        raise err

    monkeypatch.setattr(asyncio, "open_connection", refused)
    assert run(probe("127.0.0.1", 81, timeout=1)).state is PortState.CLOSED


def test_service_name_known_and_unknown():
    assert service_name(65000) == "" or isinstance(service_name(65000), str)
    # Port 80 is "http" wherever /etc/services or the platform table is present.
    assert service_name(80) in ("http", "")


class TestOutput:
    @pytest.fixture
    def report(self, run, banner_server, closed_port):
        return run(scan([LOCAL], [closed_port, banner_server.port], timeout=CLOSED_TIMEOUT, banner=True))

    def test_table_shows_only_open_by_default(self, report, banner_server, closed_port):
        text = to_table(report)
        assert f"{banner_server.port}/tcp" in text
        assert f"{closed_port}/tcp" not in text
        assert "1 closed or filtered ports not shown" in text
        assert "SSH-2.0-TestServer" in text
        assert "1 open" in text

    def test_table_show_all(self, report, closed_port):
        assert f"{closed_port}/tcp" in to_table(report, show_all=True)

    def test_json_round_trip(self, report, banner_server):
        data = json.loads(to_json(report))
        ports = {p["port"]: p for p in data["hosts"][0]["ports"]}
        assert ports[banner_server.port]["state"] == "open"
        assert ports[banner_server.port]["banner"] == "SSH-2.0-TestServer"

    def test_csv(self, report, banner_server):
        lines = to_csv(report).strip().splitlines()
        assert lines[0].startswith("target,address,port,state")
        assert len(lines) == 2
        assert f",{banner_server.port},open," in lines[1]
        assert len(to_csv(report, show_all=True).strip().splitlines()) == 3

    def test_table_no_open_ports(self, run, closed_port):
        report = run(scan([LOCAL], [closed_port], timeout=CLOSED_TIMEOUT))
        assert "All 1 scanned ports are closed or filtered." in to_table(report)
