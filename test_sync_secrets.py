"""Tests for sync_secrets: linked stacks (deployed by Komodo, not the broker) filled from
Proton Pass, against the fakes of test_secrets.py.

Run:  python -m pytest -q test_sync_secrets.py
"""
import pytest

import broker as b
from test_secrets import FakeKomodo, FakeNAS, FakeTelegram, FakeVault

REF = "pass://Homelab/Alpha Vantage/api key"
DOCRAG_ENV = "DATA_ROOT=/mnt/ssd_pool/apps_data/docrag\nDOCRAG_TELEGRAM_TOKEN=[[TG]]\n"


class GitHub:
    def __init__(self):
        self.files = {("docs-rag", "compose/pass-refs.env"): f"# refs\nDOCRAG_ALPHAVANTAGE_KEY={REF}\n"}
        self.sha = "feedbeef12"

    def read_file(self, repo, path):
        return self.sha, self.files[(repo, path)]


class Komodo(FakeKomodo):
    def __init__(self):
        super().__init__()
        self.env = DOCRAG_ENV
        self.redeployed = 0

    def find_stack(self, name):
        return "stack-docrag" if name == "docrag" else None

    def deploy_current(self, sid):
        assert sid == "stack-docrag"
        self.redeployed += 1


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("LINKED_STACKS", "docrag=docs-rag:compose/pass-refs.env")
    cfg = b.Config()
    cfg.db_path = str(tmp_path / "broker.db")
    store = b.Store(cfg.db_path)
    gh, ko, tg, vault = GitHub(), Komodo(), FakeTelegram(), FakeVault({REF: "AV-KEY-1"})
    br = b.Broker(cfg, store, gh, ko, FakeNAS(), tg, None, vault)
    br._run_async = lambda fn, *a: fn(*a)
    return dict(cfg=cfg, store=store, gh=gh, ko=ko, tg=tg, vault=vault, br=br)


def sync(e):
    return e["br"].get_request(e["br"].sync_secrets("docrag")["request_id"])


def test_linked_stacks_setting():
    cfg = b.Config()
    cfg.linked_stacks = "docrag=docs-rag:compose/pass-refs.env, other=repo2:refs.env,broken"
    assert cfg.linked() == {"docrag": ("docs-rag", "compose/pass-refs.env"),
                            "other": ("repo2", "refs.env")}


def test_unlinked_stack_is_refused(env):
    assert "not a linked stack" in str(pytest.raises(b.BrokerError, env["br"].sync_secrets, "hub").value)


def test_new_reference_waits_for_ben_then_fills_and_redeploys(env):
    res = sync(env)
    assert res["status"] == "waiting_approval", res
    assert res["waiting_for"] == ["DOCRAG_ALPHAVANTAGE_KEY"]
    assert env["ko"].redeployed == 0 and env["ko"].vars == {} and env["vault"].reads == 1
    (sreq, text), = env["tg"].asked.items()
    assert "stack docrag" in text and REF in text and "AV-KEY-1" not in text
    env["br"].decide(sreq, True)
    done = env["br"].get_request(res["request_id"])
    assert done["status"] == "done", done
    assert done["secrets"] == ["DOCRAG_ALPHAVANTAGE_KEY"]
    assert env["ko"].vars == {"BROKER_DOCRAG__DOCRAG_ALPHAVANTAGE_KEY": "AV-KEY-1"}
    assert "DOCRAG_ALPHAVANTAGE_KEY='[[BROKER_DOCRAG__DOCRAG_ALPHAVANTAGE_KEY]]'" in env["ko"].env
    assert env["ko"].env.startswith(DOCRAG_ENV.rstrip("\n"))   # Ben's own lines are kept
    assert env["ko"].redeployed == 1
    assert "AV-KEY-1" not in str(done)


def test_approved_reference_resyncs_without_asking(env):
    sreq = sync(env)["secrets_request_id"]
    env["br"].decide(sreq, True)
    env["vault"].values[REF] = "AV-KEY-2"                        # rotated in Proton Pass
    res = sync(env)
    assert res["status"] == "done" and len(env["tg"].asked) == 1
    assert env["ko"].vars["BROKER_DOCRAG__DOCRAG_ALPHAVANTAGE_KEY"] == "AV-KEY-2"
    assert env["ko"].redeployed == 2


def test_denied_changes_nothing(env):
    res = sync(env)
    env["br"].decide(res["secrets_request_id"], False)
    assert env["br"].get_request(res["request_id"])["status"] == "denied"
    assert env["ko"].env == DOCRAG_ENV and env["ko"].redeployed == 0


def test_name_set_by_hand_in_komodo_is_refused(env):
    env["ko"].env = DOCRAG_ENV + "DOCRAG_ALPHAVANTAGE_KEY=typed\n"
    res = sync(env)
    assert res["status"] == "refused" and "also set directly" in res["problems"][0]
    assert env["tg"].asked == {}


def test_unreadable_reference_is_refused_without_asking(env):
    env["vault"].values = {}

    def fail(refs):
        raise RuntimeError(f"could not read {REF}: no such item")
    env["vault"].resolve = fail
    res = sync(env)
    assert res["status"] == "refused" and env["tg"].asked == {}


def test_a_second_sync_waits_for_the_first(env):
    sync(env)
    with pytest.raises(b.BrokerError, match="waiting_approval"):
        env["br"].sync_secrets("docrag")


def test_load_env_file(tmp_path, monkeypatch):
    f = tmp_path / "broker.env"
    f.write_text('# comment\n\nA=plain\nexport B="quoted value"\nC=\'single\'\n'
                 "D=value # note\nE=has#hash\nbad line\nALREADY=file\n")
    for k in "ABCDE":
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("ALREADY", "env")
    assert b.load_env_file(str(f)) == 5
    import os
    assert [os.environ[k] for k in "ABCDE"] == ["plain", "quoted value", "single", "value", "has#hash"]
    assert os.environ["ALREADY"] == "env"
    assert b.load_env_file(str(tmp_path / "missing.env")) == 0


def test_komodo_waits_out_a_busy_stack(monkeypatch):
    class R:
        def __init__(self, code, body):
            self.status_code, self.text, self._body = code, body, body

        def json(self):
            return {"ok": self._body}

    answers = [R(500, '{"error":"Stack busy"}'), R(500, '{"error":"Stack busy"}'), R(200, "done")]
    monkeypatch.setattr(b.httpx, "post", lambda *a, **k: answers.pop(0))
    monkeypatch.setattr(b.time, "sleep", lambda s: None)
    ko = b.Komodo(b.Config())
    assert ko._call("write", "UpdateStack", {}) == {"ok": "done"}
    answers[:] = [R(500, '{"error":"Stack busy"}')] * 3
    ko.BUSY_WAIT = 0
    with pytest.raises(RuntimeError, match="busy"):
        ko._call("write", "UpdateStack", {})
    answers[:] = [R(400, "bad request")]
    with pytest.raises(RuntimeError, match="400"):
        ko._call("write", "UpdateStack", {})
