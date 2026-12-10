"""Tests for delete_app against fake GitHub, Komodo, TrueNAS, Telegram, Cloudflare and Healthchecks.

Run:  python -m pytest -q test_delete_app.py
"""
import json
import os
import time

import pytest

for k in ["BROKER_TOKEN", "TELEGRAM_BOT_TOKEN", "KOMODO_API_KEY", "KOMODO_API_SECRET",
          "KOMODO_GIT_ACCOUNT", "TRUENAS_API_KEY", "CF_API_TOKEN", "HC_API_KEY"]:
    os.environ.setdefault(k, "x")
for k in ["TELEGRAM_CHAT_ID", "GITHUB_APP_ID", "GITHUB_INSTALLATION_ID"]:
    os.environ.setdefault(k, "1")

import broker as b  # noqa: E402


class Log(list):
    def names(self):
        return [c[0] for c in self]


class FakeGitHub:
    def __init__(self, log):
        self.log, self.repos, self.revoked = log, {"homelab-pub-test": False}, []

    def retire_repo(self, repo, new_name):
        self.log.append(("gh.retire", repo, new_name))
        if repo in self.repos:
            self.repos[new_name] = True
            del self.repos[repo]
        return f"https://github.com/dundee-s-homelab/{new_name}" if new_name in self.repos else ""

    def revoke_token(self, token):
        self.revoked.append(token)


class FakeKomodo:
    def __init__(self, log):
        self.log, self.stacks, self.keys_deleted, self.perms = log, {"stack-1"}, [], {}
        self.exists_error = None

    def stack_exists(self, sid):
        if self.exists_error:
            raise RuntimeError(self.exists_error)
        return sid in self.stacks

    def destroy_stack(self, sid):
        self.log.append(("komodo.destroy", sid))

    def delete_stack(self, sid):
        self.log.append(("komodo.delete", sid))
        self.stacks.discard(sid)

    def set_permission(self, sid, level):
        self.perms[sid] = level

    def permission_level(self, sid):
        return self.perms.get(sid, "None")

    def delete_agent_key(self, key):
        self.keys_deleted.append(key)


class FakeNAS:
    def __init__(self, log):
        self.log = log
        self.datasets = {"ssd_pool/apps_data", "ssd_pool/apps_data/pub-test"}
        self.snaps = set()
        self.rename_fail = 0

    def dataset_exists(self, name):
        return name in self.datasets

    def snapshot_exists(self, full):
        return full in self.snaps

    def snapshot(self, app, name):
        full = f"ssd_pool/apps_data/{app}@{name}"
        self.log.append(("nas.snapshot", full))
        self.snaps.add(full)
        return full

    def ensure_dataset(self, name):
        self.datasets.add(name)

    def rename_dataset(self, src, dst):
        if self.rename_fail:
            self.rename_fail -= 1
            raise RuntimeError("dataset is busy")
        self.log.append(("nas.rename", src, dst))
        self.datasets.discard(src)
        self.datasets.add(dst)
        self.snaps = {s.replace(src + "@", dst + "@") for s in self.snaps}


class FakeTelegram:
    def __init__(self):
        self.asked, self.told = {}, []

    def ask(self, rid, text):
        self.asked[rid] = text
        return len(self.asked)

    def tell(self, text, message_id=None):
        self.told.append(text)


class FakeCF:
    def __init__(self, log):
        self.log = log

    def set_route(self, host, service):
        self.log.append(("cf.route", host, service))

    def delete_record(self, rid):
        self.log.append(("cf.dns_delete", rid))

    def delete_access_app(self, aid):
        self.log.append(("cf.access_delete", aid))


class FakeHC:
    def __init__(self, log):
        self.log = log

    def delete_check(self, uuid):
        self.log.append(("hc.delete", uuid))


@pytest.fixture
def env(tmp_path):
    log = Log()
    cfg = b.Config()
    cfg.db_path = str(tmp_path / "broker.db")
    cfg.gatus_dir = str(tmp_path / "gatus")
    os.makedirs(cfg.gatus_dir)
    store = b.Store(cfg.db_path)
    gh, ko, nas, tg = FakeGitHub(log), FakeKomodo(log), FakeNAS(log), FakeTelegram()
    exp = b.Exposure(cfg, store, FakeCF(log), FakeHC(log))
    br = b.Broker(cfg, store, gh, ko, nas, tg, exp)
    br._run_async = lambda fn, *a: fn(*a)          # run deletions inline
    store.q("INSERT INTO apps (name, repo, stack_id, port, created) VALUES (?,?,?,?,?)",
            ("pub-test", "https://github.com/dundee-s-homelab/homelab-pub-test", "stack-1", 8090, time.time()))
    br._write_gatus("pub-test", 8090)
    return dict(log=log, cfg=cfg, store=store, gh=gh, ko=ko, nas=nas, tg=tg, br=br, exp=exp)


def make_public(e):
    e["exp"]._save("pub-test", public=1, access="cloudflare_access", hostname="pub-test.therben.ca",
                   port=8090, health_path="/", cf_dns_record_id="dns-1", cf_access_app_id="acc-1",
                   hc_check_uuid="hc-1", hc_ping_url="https://hc-ping.com/hc-1")


def approve_delete(e, reason="PoC exposure tests are finished"):
    rid = e["br"].delete_app("pub-test", reason)["request_id"]
    e["br"].decide(rid, True)
    return rid, e["br"].get_request(rid)


def test_full_delete_of_public_app(env):
    make_public(env)
    rid = env["br"].delete_app("pub-test", "PoC exposure tests are finished")["request_id"]
    text = env["tg"].asked[rid]
    assert "DELETE app: pub-test" in text and "https://pub-test.therben.ca" in text
    assert "Access app" in text and "_deleted/pub-test-" in text and "archived" in text
    env["br"].decide(rid, True)
    res = env["br"].get_request(rid)
    assert res["status"] == "done", res
    names = env["log"].names()
    # stop before snapshot, snapshot before stack deletion and before moving the data
    assert names.index("komodo.destroy") < names.index("nas.snapshot") < names.index("komodo.delete")
    assert names.index("nas.snapshot") < names.index("nas.rename")
    assert ("cf.route", "pub-test.therben.ca", None) in env["log"]
    assert ("cf.dns_delete", "dns-1") in env["log"] and ("cf.access_delete", "acc-1") in env["log"]
    assert ("hc.delete", "hc-1") in env["log"]
    assert not os.path.exists(os.path.join(env["cfg"].gatus_dir, "pub-test.yaml"))
    assert res["data_kept_at"].startswith("ssd_pool/apps_data/_deleted/pub-test-")
    assert res["final_snapshot"] in env["nas"].snaps
    assert res["repo_kept_at"].endswith(res["data_kept_at"].rsplit("pub-test-", 1)[1])
    assert "homelab-pub-test" not in env["gh"].repos
    assert env["store"].app("pub-test") is None
    assert not env["store"].q("SELECT 1 FROM exposure WHERE app='pub-test'")
    assert env["br"].list_apps() == []
    assert any(t.startswith("Deleted: pub-test") for t in env["tg"].told)
    # the name is free again
    assert not env["br"]._deleting("pub-test")


def test_lan_only_app_touches_no_cloudflare(env):
    rid, res = approve_delete(env)
    assert res["status"] == "done", res
    assert "none (LAN-only app)" in env["tg"].asked[rid]
    assert not [c for c in env["log"] if c[0].startswith(("cf.", "hc."))]


def test_active_grant_is_revoked_and_pending_requests_cancelled(env):
    s = env["store"]
    g = s.new_request("grant", "pub-test", {"minutes": 30, "reason": "x"})
    s.update(g, status="active", expires=time.time() + 1800, result=json.dumps({
        "komodo_api_key": "K1", "clone_url": "https://x-access-token:TOK1@github.com/o/r.git"}))
    p = s.new_request("exposure", "pub-test", {"public": True})
    rid, res = approve_delete(env)
    assert res["status"] == "done", res
    assert "Active grants: 1" in env["tg"].asked[rid]
    assert s.get(g)["status"] == "expired"
    assert env["ko"].keys_deleted == ["K1"] and env["gh"].revoked == ["TOK1"]
    assert s.get(p)["status"] == "cancelled"
    env["br"].decide(p, True)                       # a late tap on the cancelled request does nothing
    assert s.get(p)["status"] == "cancelled"


def test_deny_changes_nothing(env):
    make_public(env)
    rid = env["br"].delete_app("pub-test", "PoC exposure tests are finished")["request_id"]
    env["br"].decide(rid, False)
    assert env["br"].get_request(rid)["status"] == "denied"
    assert env["log"] == []
    assert env["store"].app("pub-test") is not None
    assert os.path.exists(os.path.join(env["cfg"].gatus_dir, "pub-test.yaml"))


def test_failure_then_resume_from_the_failed_step(env):
    make_public(env)
    env["nas"].rename_fail = 1
    rid, res = approve_delete(env)
    assert res["status"] == "failed"
    assert "stopped at step 'dataset'" in res["message"]
    assert res["failed_step"] == "dataset" and "final_snapshot" in res["done"]
    assert env["store"].app("pub-test") is not None          # record kept until the end
    # nothing else can start on the app meanwhile
    with pytest.raises(b.BrokerError, match="being deleted"):
        env["br"].request_grant("pub-test", 10, "more work")
    with pytest.raises(b.BrokerError, match="being deleted"):
        env["br"].set_exposure("pub-test", True, "cloudflare_access", "want it public again")
    rid2 = env["br"].delete_app("pub-test", "retry after freeing the dataset")["request_id"]
    assert "RESUME deleting pub-test" in env["tg"].asked[rid2]
    env["br"].decide(rid2, True)
    res2 = env["br"].get_request(rid2)
    assert res2["status"] == "done", res2
    names = env["log"].names()
    assert names.count("komodo.destroy") == 1 and names.count("nas.snapshot") == 1
    assert names.count("cf.dns_delete") == 1
    assert res2["final_snapshot"] in env["nas"].snaps


def test_unknown_komodo_error_is_not_read_as_gone(env):
    env["ko"].exists_error = "Komodo GetStack failed (502): bad gateway"
    rid, res = approve_delete(env)
    assert res["status"] == "failed" and "stop_stack" in res["message"]
    assert "nas.snapshot" not in env["log"].names()


def test_refusals(env):
    with pytest.raises(b.BrokerError, match="not a broker-managed app"):
        env["br"].delete_app("plex", "remove the media server")
    with pytest.raises(b.BrokerError, match="reason"):
        env["br"].delete_app("pub-test", "bye")
    env["br"].delete_app("pub-test", "PoC exposure tests are finished")
    with pytest.raises(b.BrokerError, match="already waiting"):
        env["br"].delete_app("pub-test", "PoC exposure tests are finished")
    with pytest.raises(b.BrokerError, match="being deleted"):
        env["br"].request_grant("pub-test", 10, "sneak in a grant")


def test_restart_mid_deletion_can_resume(env):
    rid = env["br"].delete_app("pub-test", "PoC exposure tests are finished")["request_id"]
    env["store"].claim_pending(rid, "working")       # broker died while running
    env["br"].recover()
    assert env["br"].get_request(rid)["status"] == "failed"
    rid2, res = approve_delete(env, "resume after restart please")
    assert res["status"] == "done", res


def test_delete_app_is_an_mcp_tool(env):
    import asyncio
    tools = asyncio.run(b.build_mcp(env["br"]).list_tools())
    t = [x for x in tools if x.name == "delete_app"]
    assert t and "OWNER ONLY" in t[0].description


# ---- the real clients' new methods, with HTTP / RPC faked

class Resp:
    def __init__(self, code, body=None):
        self.status_code, self._b, self.text = code, body or {}, json.dumps(body or {})

    def json(self):
        return self._b


def test_github_retire_renames_then_archives(env, monkeypatch, tmp_path):
    key = tmp_path / "k.pem"
    key.write_text("x")
    env["cfg"].gh_key_file = str(key)
    gh = b.GitHub(env["cfg"])
    monkeypatch.setattr(gh, "_installation_token", lambda body: {"token": "T"})
    repos = {"homelab-pub-test": {"name": "homelab-pub-test", "archived": False}}
    calls = []

    def get(url, **kw):
        name = url.rsplit("/", 1)[1]
        r = repos.get(name)
        return Resp(200, {**r, "html_url": f"https://github.com/o/{name}"}) if r else Resp(404)

    def patch(url, json=None, **kw):
        name = url.rsplit("/", 1)[1]
        calls.append((name, json))
        if "name" in json:
            repos[json["name"]] = {**repos.pop(name), "name": json["name"]}
        else:
            repos[name].update(json)
        return Resp(200, {})

    monkeypatch.setattr(b.httpx, "get", get)
    monkeypatch.setattr(b.httpx, "patch", patch)
    url = gh.retire_repo("homelab-pub-test", "homelab-pub-test-deleted-20261108-1800")
    assert url.endswith("homelab-pub-test-deleted-20261108-1800")
    assert calls == [("homelab-pub-test", {"name": "homelab-pub-test-deleted-20261108-1800"}),
                     ("homelab-pub-test-deleted-20261108-1800", {"archived": True})]
    calls.clear()
    assert gh.retire_repo("homelab-pub-test", "homelab-pub-test-deleted-20261108-1800") == url
    assert calls == []                                   # rerun: already renamed and archived
    assert gh.retire_repo("homelab-gone", "homelab-gone-deleted-x") == ""


def test_truenas_rename_waits_for_job(env, monkeypatch):
    nas = b.TrueNAS(env["cfg"])
    seen = []
    states = iter(["RUNNING", "SUCCESS"])

    def call(method, params):
        seen.append(method)
        if method == "pool.dataset.attachments":
            return []
        if method == "pool.dataset.rename":
            assert params[1] == {"new_name": params[1]["new_name"], "force": True}
            return 42
        if method == "core.get_jobs":
            return [{"id": 42, "state": next(states)}]

    monkeypatch.setattr(nas, "_call", call)
    monkeypatch.setattr(b.time, "sleep", lambda s: None)
    nas.rename_dataset("ssd_pool/apps_data/pub-test", "ssd_pool/apps_data/_deleted/pub-test-x")
    assert seen == ["pool.dataset.attachments", "pool.dataset.rename", "core.get_jobs", "core.get_jobs"]


def test_truenas_rename_forces_past_snapshot_tasks_only(env, monkeypatch):
    nas = b.TrueNAS(env["cfg"])
    att = [{"type": "Snapshot Task", "service": None, "attachments": ["ssd_pool/apps_data - auto-%Y-%m-%d_%H-%M"]}]
    sent = {}

    def call(method, params):
        if method == "pool.dataset.attachments":
            return att
        sent["rename"] = params
        return None

    monkeypatch.setattr(nas, "_call", call)
    nas.rename_dataset("ssd_pool/apps_data/pub-test", "ssd_pool/apps_data/_deleted/pub-test-x")
    assert sent["rename"][1]["force"] is True
    att.append({"type": "SMB Share", "service": "cifs", "attachments": ["pub"]})
    sent.clear()
    with pytest.raises(RuntimeError, match="still in use .*SMB Share: pub"):
        nas.rename_dataset("ssd_pool/apps_data/pub-test", "ssd_pool/apps_data/_deleted/pub-test-x")
    assert not sent


def test_truenas_error_keeps_details():
    e = b.TrueNASError(-32602, "Invalid params", {"errors": [["force", "in use"]]})
    assert "in use" in str(e)


def test_komodo_stack_exists_and_destroy(env, monkeypatch):
    ko = b.Komodo(env["cfg"])
    def call(kind, typ, params):
        if typ == "GetStack":
            if params["stack"] == "gone":
                raise RuntimeError("Komodo GetStack failed (500): Did not find any Stack matching gone")
            return {"_id": {"$oid": "s1"}}
        if typ == "DestroyStack":
            return {"_id": {"$oid": "u1"}}
        if typ == "GetUpdate":
            return {"status": "Complete", "success": False,
                    "logs": [{"stage": "compose down", "success": False, "stderr": "boom"}]}
    monkeypatch.setattr(ko, "_call", call)
    assert ko.stack_exists("s1") and not ko.stack_exists("gone")
    with pytest.raises(RuntimeError, match="stop stack failed: compose down: boom"):
        ko.destroy_stack("s1")
