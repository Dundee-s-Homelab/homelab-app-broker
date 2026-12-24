"""Tests for list_containers and container_logs against a fake Komodo.

Run:  python -m pytest -q test_container_logs.py
"""
import asyncio
import json
from datetime import datetime, timedelta, timezone

import pytest

from test_secrets import Resp, b, env  # noqa: F401  (env is a fixture)

BOT = "7712345678:AAH" + "x" * 32


class LogKomodo:
    def __init__(self):
        self.containers = [{"name": n, "state": "running", "status": "Up 2 hours (healthy)", "image": "i:1"}
                           for n in ("mail-mirror-scanner-1", "mail-mirror-app-1", "app-broker-app-broker-1")]
        self.info = {"Config": {"Env": ["API_TOKEN=tok-en/123+x", "DATABASE_URL=postgres://u:dbpw99@db/x",
                                        "KEY_FILE=/run/key.pem", "TZ=UTC"]},
                     "State": {"Status": "running", "StartedAt": "2026-12-18T13:00:00.5Z"}, "RestartCount": 2}
        self.log = {"success": True, "stdout": "", "stderr": ""}
        self.tails = []

    def list_containers(self):
        return self.containers

    def inspect_container(self, name):
        return self.info

    def secret_values(self):
        return ["komodo-secret-1", ""]

    def container_log(self, name, tail):
        self.tails.append((name, tail))
        return self.log


@pytest.fixture
def lk(env):  # noqa: F811
    env["br"].komodo = LogKomodo()
    return env["br"]


def test_streams_are_merged_in_local_time(lk):
    lk.komodo.log.update(stdout="2026-12-18T14:00:01.100000000Z one\n2026-12-18T14:00:03.000000000Z three\n",
                         stderr="2026-12-18T14:00:02.000000000Z two\n")
    r = lk.container_logs("scanner")
    assert r["container"] == "mail-mirror-scanner-1" and r["timezone"] == "America/Toronto"
    assert r["log"].split("\n") == ["2026-12-18 09:00:01.100 one", "2026-12-18 09:00:02.000 two",
                                    "2026-12-18 09:00:03.000 three"]
    assert r["started"] == "2026-12-18T08:00:00-05:00" and r["restarts"] == 2
    assert lk.komodo.tails == [("mail-mirror-scanner-1", 100)]


def test_secrets_are_removed(lk):
    lk.cfg.tg_token = "brokers-own-token"
    jwt = "eyJhbGciOiJI.eyJzdWIiOiIx.c2ln"
    leaks = ["tok-en/123+x", "tok-en%2F123%2Bx", "dbpw99", "komodo-secret-1", "brokers-own-token", BOT, jwt,
             "ghp_" + "a" * 30, "hunter2hunter2", "abcdefgh12345"]
    lk.komodo.log["stdout"] = "\n".join(
        ["2026-12-18T14:00:00Z GET https://api.telegram.org/bot" + BOT + "/getUpdates"]
        + [f"2026-12-18T14:00:01Z saw {x} end" for x in leaks if x not in ("hunter2hunter2", "abcdefgh12345")]
        + ['2026-12-18T14:00:02Z {"password": "hunter2hunter2"} Authorization: Bearer abcdefgh12345'])
    text = json.dumps(lk.container_logs("scanner"))
    for x in leaks:
        assert x not in text, x
    lk.komodo.log["stdout"] = "2026-12-18T14:00:00Z \x1b[32mHomelab\x1b[0m vault komodo-\x1b[1msecret-1"
    assert lk.container_logs("scanner")["log"].endswith(" Homelab vault [redacted]")
    assert "getUpdates" in text and "/run/key.pem" not in text


def test_secrets_in_nested_json_and_arguments_are_removed(lk):
    settings = json.dumps({"command": "uvx", "args": "x --api-key inargs-1", "transportType": "STDIO",
                           "env": json.dumps({"X_HOST": "10.0.0.1", "X_PASSWORD": "in env, 1"})})
    twice = json.dumps(json.dumps({"db_password": "nested \\ pw", "user": "bob"}))
    lines = ["Query parameters: " + settings, "retry with " + settings, "body " + twice,
             "STDIO transport: command=npx, args=truenas-mcp --api-key 1-flagvalue --host 10.0.0.2",
             'spawn ["srv","--token","listvalue","--port","80"]', "run --password=eqvalue -v",
             "'secret': 'has space, and comma'",
             "GET /stdio?command=uvx&env=%7B%22X_PASSWORD%22%3A%22urlvalue%22%7D&transportType=STDIO 200"]
    lk.komodo.log["stdout"] = "\n".join("2026-12-18T14:00:00Z " + x for x in lines)
    text = lk.container_logs("scanner")["log"]
    for x in ("inargs-1", "in env, 1", "nested", "flagvalue", "listvalue", "eqvalue", "has space", "urlvalue"):
        assert x not in text, x
    for x in ("Query parameters: [redacted]", "--host 10.0.0.2", '"--port","80"', "10.0.0.1", "bob", " -v",
              "&transportType=STDIO 200"):
        assert x in text, x


def test_ordinary_lines_are_kept(lk):
    lines = ["Loaded 12 tokens", "token_type: bearer", "input tokens: 5120 output tokens: 88", "--token-file /run/t",
             'password is required', '{"api_key": "", "model": "x"}', "Fetched 1 tools from unifi in 3.78ms"]
    lk.komodo.log["stdout"] = "\n".join("2026-12-18T14:00:00Z " + x for x in lines)
    assert [x.split(" ", 2)[2] for x in lk.container_logs("scanner")["log"].split("\n")] == lines


def test_search_cannot_probe_a_secret(lk):
    lk.komodo.log["stdout"] = "2026-12-18T14:00:00Z using komodo-secret-1 now"
    assert lk.container_logs("scanner", contains="komodo-sec")["lines"] == 0
    assert lk.container_logs("scanner", contains="USING")["lines"] == 1
    assert lk.komodo.tails[-1][1] == b.LOG_SCAN_MAX


def test_since_and_tail(lk):
    now = datetime.now(timezone.utc)
    lk.komodo.log["stdout"] = "\n".join(
        (now - timedelta(minutes=m)).strftime("%Y-%m-%dT%H:%M:%S.000000000Z") + f" m{m}" for m in (90, 20, 5, 1))
    r = lk.container_logs("scanner", since_minutes=30, tail=2)
    assert [x.split()[-1] for x in r["log"].split("\n")] == ["m5", "m1"] and r["older_lines_left_out"] == 1


def test_size_cap_keeps_newest(lk):
    lk.komodo.log["stdout"] = "\n".join(f"2026-12-18T14:00:{i:02d}Z {i} " + "y" * 3000 for i in range(30))
    r = lk.container_logs("scanner")
    assert len(r["log"]) <= b.LOG_CHARS_MAX and " 29 " in r["log"] and r["older_lines_left_out"] > 0


def test_name_must_match_one_listed_container(lk):
    for bad in ("mail-mirror", "", "nope; rm -rf /"):
        with pytest.raises(b.BrokerError):
            lk.container_logs(bad)
    for kw in ({"tail": 0}, {"tail": 99999}, {"since_minutes": -1}):
        with pytest.raises(b.BrokerError):
            lk.container_logs("scanner", **kw)
    assert lk.komodo.tails == []


def test_no_logs_when_secrets_cannot_be_looked_up(lk):
    lk.komodo.info = {}
    with pytest.raises(b.BrokerError):
        lk.container_logs("scanner")

    def down():
        raise RuntimeError("Komodo ListVariables failed (500)")
    lk.komodo.info, lk.komodo.secret_values = {"Config": {"Env": []}}, down
    with pytest.raises(b.BrokerError):
        lk.container_logs("scanner")
    assert lk.komodo.tails == []


def test_stopped_and_unhealthy_details(lk):
    lk.komodo.info["State"] = {"Status": "exited", "ExitCode": 137, "OOMKilled": True,
                               "StartedAt": "0001-01-01T00:00:00Z", "FinishedAt": "2026-12-18T13:00:00Z",
                               "Health": {"Status": "unhealthy", "Log": [{"Output": "refused komodo-secret-1"}]}}
    r = lk.container_logs("scanner")
    assert (r["exit_code"], r["out_of_memory"], r["started"]) == (137, True, None)
    assert r["last_health_check"] == "refused [redacted]"


@pytest.mark.parametrize("old", [True, False])
def test_both_komodo_versions(env, monkeypatch, old):  # noqa: F811
    known = {"ListDockerContainers", "InspectDockerContainer"} if old else {"ListContainers", "InspectContainer"}
    sent = []

    def post(url, json=None, **kw):
        assert url.endswith("/read")
        sent.append((json["type"], json["params"]))
        if json["type"] in known | {"GetContainerLog"}:
            return Resp(200, [{"name": "a"}] if "List" in json["type"] else {"Config": {}})
        return Resp(422, {"error": "unknown variant `%s`" % json["type"]})
    monkeypatch.setattr(b.httpx, "post", post)
    ko = b.Komodo(env["cfg"])
    assert ko.list_containers() == [{"name": "a"}] and ko.inspect_container("a") == {"Config": {}}
    ko.container_log("a", 50)
    assert sent[-1] == ("GetContainerLog", {"server": "truenas", "container": "a", "tail": 50, "timestamps": True})


def test_mcp_tools(lk):
    lk.komodo.log["stdout"] = "2026-12-18T14:00:00Z hi"
    mcp = b.build_mcp(lk)
    tools = {t.name: t for t in asyncio.run(mcp.list_tools())}
    assert tools["container_logs"].annotations.readOnlyHint and tools["list_containers"].annotations.readOnlyHint
    out = str(asyncio.run(mcp.call_tool("container_logs", {"container": "scanner"})))
    assert "09:00:00.000 hi" in out
    assert "matches several" in str(asyncio.run(mcp.call_tool("container_logs", {"container": "mirror"})))
    assert "mail-mirror-app-1" in str(asyncio.run(mcp.call_tool("list_containers", {"name": "app-1"})))
