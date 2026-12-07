import json

from portscan.cli import main


def test_scans_localhost_json(capsys, banner_server, closed_port):
    code = main(["127.0.0.1", "-p", f"{closed_port},{banner_server.port}", "-o", "json", "-b"])
    assert code == 0
    data = json.loads(capsys.readouterr().out)
    open_ports = [p["port"] for p in data["hosts"][0]["ports"] if p["state"] == "open"]
    assert open_ports == [banner_server.port]


def test_refuses_public_target(capsys):
    code = main(["8.8.8.8", "-p", "53"])
    assert code == 3
    err = capsys.readouterr().err
    assert "refused" in err and "--i-have-permission" in err


def test_bad_ports(capsys):
    assert main(["127.0.0.1", "-p", "70000"]) == 2
    assert "out of range" in capsys.readouterr().err


def test_bad_timeout(capsys):
    assert main(["127.0.0.1", "-t", "0"]) == 2


def test_bad_concurrency(capsys):
    assert main(["127.0.0.1", "-c", "0"]) == 2


def test_table_output(capsys, banner_server):
    assert main(["127.0.0.1", "-p", str(banner_server.port)]) == 0
    out = capsys.readouterr().out
    assert "Scan report for 127.0.0.1" in out
    assert f"{banner_server.port}/tcp" in out
