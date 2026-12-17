"""Tests for Proton Pass secrets (secrets.env) against fake GitHub, Komodo, Telegram and pass-cli.

Run:  python -m pytest -q test_secrets.py
"""
import json
import os
import stat
import time

import pytest

for k in ["BROKER_TOKEN", "TELEGRAM_BOT_TOKEN", "KOMODO_API_KEY", "KOMODO_API_SECRET",
          "KOMODO_GIT_ACCOUNT", "TRUENAS_API_KEY"]:
    os.environ.setdefault(k, "x")
for k in ["TELEGRAM_CHAT_ID", "GITHUB_APP_ID", "GITHUB_INSTALLATION_ID"]:
    os.environ.setdefault(k, "1")

import broker as b  # noqa: E402

COMPOSE = """services:
  web:
    image: nginx:1.27
    ports: ["${APP_PORT}:80"]
    environment:
      OPENAI_API_KEY: ${OPENAI_API_KEY}
"""
BASE_ENV = ("APP_NAME=demo\nAPP_DATA=/mnt/ssd_pool/apps_data/demo\nAPP_PORT=8091\n"
            "DB_PASSWORD=generated\n# OPENAI_API_KEY= (added by Ben)\n")
REF = "pass://Homelab/OpenAI/api_key"


class FakeGitHub:
    def __init__(self):
        self.files = {"compose.yaml": COMPOSE}
        self.sha = "abc1234def"

    def read_file(self, repo, path):
        return self.sha, self.files[path]

    def read_at(self, repo, path, sha):
        assert sha == self.sha
        return self.files.get(path)

    def revoke_token(self, token):
        pass


class FakeKomodo:
    def __init__(self):
        self.env = BASE_ENV
        self.vars = {}
        self.deployed = []
        self.calls = []

    def get_environment(self, sid):
        return self.env

    def set_environment(self, sid, env):
        self.calls.append("set_environment")
        self.env = env

    def set_secret_variable(self, name, value, description):
        self.calls.append(("set_var", name))
        self.vars[name] = value

    def delete_variable(self, name):
        self.calls.append(("del_var", name))
        self.vars.pop(name, None)

    def deploy_pinned(self, sid, sha, build):
        self.deployed.append(sha)
        return {"success": True, "failed_stages": []}

    # used by deletion
    def stack_exists(self, sid):
        return False

    def set_permission(self, sid, level):
        pass

    def delete_agent_key(self, key):
        pass

    def permission_level(self, sid):
        return "None"


class FakeVault:
    def __init__(self, values=None):
        self.values = values or {REF: "sk-live-123"}
        self.reads = 0

    enabled = True
    vaults = ["Homelab"]

    def resolve(self, refs):
        self.reads += 1
        return {n: self.values[r] for n, r in refs.items()}


class FakeTelegram:
    def __init__(self):
        self.asked, self.told = {}, []

    def ask(self, rid, text):
        self.asked[rid] = text
        return len(self.asked)

    def tell(self, text, message_id=None):
        self.told.append(text)


class FakeNAS:
    def realpath(self, p):
        return p

    def dataset_exists(self, name):
        return False


@pytest.fixture
def env(tmp_path):
    cfg = b.Config()
    cfg.db_path = str(tmp_path / "broker.db")
    store = b.Store(cfg.db_path)
    gh, ko, tg, vault = FakeGitHub(), FakeKomodo(), FakeTelegram(), FakeVault()
    br = b.Broker(cfg, store, gh, ko, FakeNAS(), tg, None, vault)
    br._run_async = lambda fn, *a: fn(*a)
    br._wait_http = lambda port: True
    store.q("INSERT INTO apps (name, repo, stack_id, port, created) VALUES (?,?,?,?,?)",
            ("demo", "https://github.com/dundee-s-homelab/homelab-demo", "stack-9", 8091, time.time()))
    g = store.new_request("grant", "demo", {"minutes": 30, "reason": "x"})
    store.update(g, status="active", expires=time.time() + 1800, result=json.dumps({}))
    return dict(cfg=cfg, store=store, gh=gh, ko=ko, tg=tg, vault=vault, br=br)


def deploy(e):
    return e["br"].get_request(e["br"].deploy("demo")["request_id"])


# ---- parsing and env helpers

def test_parse_secret_refs():
    refs, problems = b.parse_secret_refs(
        "# comment\n\nOPENAI_API_KEY=pass://Homelab/OpenAI/api_key\n"
        "QUOTED=\"pass://Homelab/External API/api_key\"\n", ["Homelab"])
    assert refs == {"OPENAI_API_KEY": REF, "QUOTED": "pass://Homelab/External API/api_key"}
    assert problems == []
    _, problems = b.parse_secret_refs(
        "lower=pass://Homelab/a/b\nAPP_PORT=pass://Homelab/a/b\nRAW=sk-live-123\n"
        "OTHER=pass://Personal/Bank/password\nXX=pass://Homelab/a/b\nXX=pass://Homelab/a/c\nnoequals\n",
        ["Homelab"])
    text = "\n".join(problems)
    assert "line 1" in text and "UPPER_SNAKE_CASE" in text
    assert "APP_ are set by the broker" in text
    assert "line 3: RAW must be exactly one pass://" in text
    assert "vault 'Personal' is not allowed" in text
    assert "XX is listed twice" in text and "line 7: expected NAME=" in text
    assert "sk-live-123" not in text


def test_value_problem():
    assert b.value_problem("sk-abc$#\" x") is None
    assert "line break" in b.value_problem("a\nb")
    assert "single quote" in b.value_problem("a'b")
    assert b.value_problem("") == "is empty"


def test_plan_env_adds_block_drops_reminder_and_finds_conflicts():
    new, problems, unused = b.plan_env(BASE_ENV, "demo", ["OPENAI_API_KEY"])
    assert problems == [] and unused == []
    assert "# OPENAI_API_KEY= (added by Ben)" not in new
    assert "OPENAI_API_KEY='[[BROKER_DEMO__OPENAI_API_KEY]]'" in new
    assert new.startswith("APP_NAME=demo") and "DB_PASSWORD=generated" in new
    # rerun is stable; removing the name removes the block and reports the unused variable
    assert b.plan_env(new, "demo", ["OPENAI_API_KEY"])[0] == new
    gone, _, unused = b.plan_env(new, "demo", [])
    assert b.ENV_BEGIN not in gone and unused == ["BROKER_DEMO__OPENAI_API_KEY"]
    _, problems, _ = b.plan_env(BASE_ENV, "demo", ["DB_PASSWORD"])
    assert "DB_PASSWORD is also set directly" in problems[0]


def test_komodo_var_name():
    assert b.komodo_var("my-app", "API_KEY") == "BROKER_MY_APP__API_KEY"


# ---- deploy flow

def test_app_without_secrets_env_is_untouched(env):
    res = deploy(env)
    assert res["status"] == "deployed", res
    assert env["ko"].env == BASE_ENV and env["ko"].calls == []
    assert "secrets" not in res and env["tg"].asked == {}


def test_new_reference_waits_for_ben_then_deploys(env):
    env["gh"].files["secrets.env"] = f"OPENAI_API_KEY={REF}\n"
    res = deploy(env)
    assert res["status"] == "waiting_approval", res
    assert env["ko"].deployed == [] and env["vault"].reads == 1   # checked, not used
    sreq = res["secrets_request_id"]
    text = env["tg"].asked[sreq]
    assert "OPENAI_API_KEY <- pass://Homelab/OpenAI/api_key" in text and "abc1234" in text
    # another deploy while waiting is refused with a pointer to the request
    with pytest.raises(b.BrokerError, match="waiting for Ben"):
        env["br"].deploy("demo")
    env["br"].decide(sreq, True)
    res = env["br"].get_request(res["request_id"])
    assert res["status"] == "deployed", res
    assert res["secrets"] == ["OPENAI_API_KEY"]
    assert env["ko"].vars == {"BROKER_DEMO__OPENAI_API_KEY": "sk-live-123"}
    assert "OPENAI_API_KEY='[[BROKER_DEMO__OPENAI_API_KEY]]'" in env["ko"].env
    # the value is nowhere the agent can read
    blob = json.dumps([dict(r) for r in env["store"].q("SELECT * FROM requests")])
    assert "sk-live-123" not in blob and "sk-live-123" not in env["ko"].env
    # next deploy: no question, value refreshed from Proton Pass
    env["tg"].asked.clear()
    assert deploy(env)["status"] == "deployed" and env["tg"].asked == {}
    assert env["vault"].reads == 3


def test_changed_reference_is_asked_again(env):
    env["gh"].files["secrets.env"] = f"OPENAI_API_KEY={REF}\n"
    env["br"].decide(deploy(env)["secrets_request_id"], True)
    env["vault"].values["pass://Homelab/OpenAI2/api_key"] = "sk-other"
    env["gh"].files["secrets.env"] = "OPENAI_API_KEY=pass://Homelab/OpenAI2/api_key\n"
    res = deploy(env)
    assert res["status"] == "waiting_approval"
    assert "(was pass://Homelab/OpenAI/api_key)" in env["tg"].asked[res["secrets_request_id"]]


def test_denied_reference_deploys_nothing(env):
    env["gh"].files["secrets.env"] = f"OPENAI_API_KEY={REF}\n"
    res = deploy(env)
    env["br"].decide(res["secrets_request_id"], False)
    res = env["br"].get_request(res["request_id"])
    assert res["status"] == "denied" and env["ko"].deployed == [] and env["ko"].vars == {}
    assert not env["store"].q("SELECT 1 FROM secret_refs")


def test_stale_wait_is_replaced_after_an_hour(env):
    env["gh"].files["secrets.env"] = f"OPENAI_API_KEY={REF}\n"
    first = deploy(env)
    env["store"].q("UPDATE requests SET created=? WHERE id=?", (time.time() - 3700, first["request_id"]))
    second = deploy(env)
    assert env["br"].get_request(first["request_id"])["status"] == "cancelled"
    assert env["store"].get(first["secrets_request_id"])["status"] == "cancelled"
    assert second["status"] == "waiting_approval"
    env["br"].decide(first["secrets_request_id"], True)     # late tap on the old one does nothing
    assert env["ko"].deployed == []


def test_bad_secrets_env_is_refused(env):
    env["gh"].files["secrets.env"] = "OPENAI_API_KEY=sk-live-123\n"
    res = deploy(env)
    assert res["status"] == "refused" and "secrets.env was refused" in res["message"]
    assert "sk-live-123" not in json.dumps(res)


def test_conflict_with_hand_set_value_is_refused(env):
    env["gh"].files["secrets.env"] = f"DB_PASSWORD={REF}\n"
    res = deploy(env)
    assert res["status"] == "refused"
    assert "DB_PASSWORD is also set directly" in res["problems"][0]


def test_without_proton_pass_secrets_env_is_refused(env):
    env["br"].vault = None
    env["gh"].files["secrets.env"] = f"OPENAI_API_KEY={REF}\n"
    res = deploy(env)
    assert res["status"] == "refused" and "isn't set up" in res["problems"][0]
    env["gh"].files["secrets.env"] = "# nothing yet\n"
    assert deploy(env)["status"] == "deployed"


def test_removing_a_line_cleans_up(env):
    env["gh"].files["secrets.env"] = f"OPENAI_API_KEY={REF}\n"
    env["br"].decide(deploy(env)["secrets_request_id"], True)
    del env["gh"].files["secrets.env"]
    assert deploy(env)["status"] == "deployed"
    assert b.ENV_BEGIN not in env["ko"].env and env["ko"].vars == {}
    # environment changed before the variable was deleted
    calls = env["ko"].calls
    assert calls.index("set_environment", calls.index(("set_var", "BROKER_DEMO__OPENAI_API_KEY")) + 1) \
        < calls.index(("del_var", "BROKER_DEMO__OPENAI_API_KEY"))


def test_unreadable_item_fails_without_deploying(env):
    env["gh"].files["secrets.env"] = "OPENAI_API_KEY=pass://Homelab/Missing/api_key\n"
    env["store"].q("INSERT INTO secret_refs VALUES ('demo','OPENAI_API_KEY','pass://Homelab/Missing/api_key',0,'x')")

    def boom(refs):
        raise RuntimeError("could not read pass://Homelab/Missing/api_key (for OPENAI_API_KEY): not found")
    env["vault"].resolve = boom
    res = deploy(env)
    assert res["status"] == "failed" and "Missing" in res["message"]
    assert env["ko"].deployed == []


def test_delete_removes_variables_and_approvals(env):
    env["gh"].files["secrets.env"] = f"OPENAI_API_KEY={REF}\n"
    env["br"].decide(deploy(env)["secrets_request_id"], True)
    env["gh"].retire_repo = lambda repo, new: ""
    env["br"].exposure.forget = lambda app: None
    rid = env["br"].delete_app("demo", "done with the demo app")["request_id"]
    assert "Proton Pass values: 1 Komodo secret variable" in env["tg"].asked[rid]
    env["br"].decide(rid, True)
    assert env["br"].get_request(rid)["status"] == "done"
    assert env["ko"].vars == {} and not env["store"].q("SELECT 1 FROM secret_refs")


def test_deploy_tool_docs_mention_secrets(env):
    import asyncio
    tools = {t.name: t for t in asyncio.run(b.build_mcp(env["br"]).list_tools())}
    assert "secrets.env" in tools["deploy"].description
    assert "secrets.env" in tools["propose_app"].description


# ---- ProtonPass against a fake pass-cli binary

FAKE_CLI = """#!/bin/sh
echo "$*" >> "$PROTON_PASS_SESSION_DIR/calls"
case "$1" in
  login)
    [ -f "$PROTON_PASS_SESSION_DIR/session" ] && { echo "Error: Already authenticated" >&2; exit 1; }
    [ "$PROTON_PASS_PERSONAL_ACCESS_TOKEN" = "pst_good::KEY" ] || { echo "invalid token" >&2; exit 1; }
    echo ok > "$PROTON_PASS_SESSION_DIR/session"; exit 0 ;;
  logout) rm -f "$PROTON_PASS_SESSION_DIR/session"; exit 0 ;;
  item)
    grep -q ok "$PROTON_PASS_SESSION_DIR/session" 2>/dev/null || { echo "session expired" >&2; exit 1; }
    [ -z "$PROTON_PASS_PERSONAL_ACCESS_TOKEN" ] || { echo "token leaked to item view" >&2; exit 9; }
    case "$3" in
      pass://Homelab/OpenAI/api_key) echo "sk-live-123" ;;
      pass://Homelab/Cert/pem) printf 'line1\\nline2\\n' ;;
      *) echo "item not found" >&2; exit 1 ;;
    esac ;;
  vault) echo "Homelab"; echo "Personal" ;;
esac
"""


@pytest.fixture
def pp(tmp_path):
    cli = tmp_path / "pass-cli"
    cli.write_text(FAKE_CLI)
    cli.chmod(cli.stat().st_mode | stat.S_IEXEC)
    cfg = b.Config()
    cfg.pass_cli, cfg.pass_session_dir, cfg.pass_token = str(cli), str(tmp_path / "s"), "pst_good::KEY"
    return b.ProtonPass(cfg)


def test_protonpass_logs_in_once_and_reads(pp):
    vals = pp.resolve({"OPENAI_API_KEY": "pass://Homelab/OpenAI/api_key"})
    assert vals == {"OPENAI_API_KEY": "sk-live-123"}
    calls = open(os.path.join(pp.cfg.pass_session_dir, "calls")).read().split("\n")
    assert calls[:3] == ["item view pass://Homelab/OpenAI/api_key", "login",
                         "item view pass://Homelab/OpenAI/api_key"]
    pp.resolve({"OPENAI_API_KEY": "pass://Homelab/OpenAI/api_key"})          # session reused
    assert open(os.path.join(pp.cfg.pass_session_dir, "calls")).read().count("login") == 1
    assert "Homelab" in pp.selftest()


def test_protonpass_errors_never_carry_values(pp):
    with pytest.raises(RuntimeError, match="line break") as e:
        pp.resolve({"CERT": "pass://Homelab/Cert/pem"})
    assert "line1" not in str(e.value)
    with pytest.raises(RuntimeError, match="item not found"):
        pp.resolve({"X": "pass://Homelab/Nope/x"})
    pp.cfg.pass_token = "pst_bad::KEY"
    os.remove(os.path.join(pp.cfg.pass_session_dir, "session"))
    with pytest.raises(RuntimeError, match="login failed: invalid token"):
        pp.resolve({"OPENAI_API_KEY": "pass://Homelab/OpenAI/api_key"})
    pp.cfg.pass_vaults = "Homelab,Work"
    pp.cfg.pass_token = "pst_good::KEY"
    with pytest.raises(RuntimeError, match="can't see vault.*Work"):
        pp.selftest()


def test_protonpass_missing_binary(pp):
    pp.cfg.pass_cli = "/nope/pass-cli"
    with pytest.raises(RuntimeError, match="pass-cli not found at /nope/pass-cli"):
        pp.resolve({"A": "pass://Homelab/OpenAI/api_key"})


# ---- the real Komodo client's new calls, with HTTP faked

class Resp:
    def __init__(self, code, body=None):
        self.status_code, self._b, self.text = code, body, json.dumps(body)

    def json(self):
        return self._b


def test_komodo_secret_variable_calls(env, monkeypatch):
    ko = b.Komodo(env["cfg"])
    sent = []
    existing = [{"name": "OTHER"}]

    def post(url, json=None, **kw):
        sent.append((json["type"], json["params"]))
        if json["type"] == "ListVariables":
            return Resp(200, existing)
        if json["type"] == "UpdateVariableValue":
            return Resp(500, {"error": "echo " + json["params"]["value"]})
        return Resp(200, {})

    monkeypatch.setattr(b.httpx, "post", post)
    ko.set_secret_variable("BROKER_DEMO__K", "sk-1", "d")
    assert sent[-1] == ("CreateVariable", {"name": "BROKER_DEMO__K", "value": "sk-1",
                                           "description": "d", "is_secret": True})
    existing.append({"name": "BROKER_DEMO__K"})
    sent.clear()
    with pytest.raises(RuntimeError) as e:
        ko.set_secret_variable("BROKER_DEMO__K", "sk-2", "d")
    assert [t for t, _ in sent] == ["ListVariables", "UpdateVariableIsSecret", "UpdateVariableValue"]
    assert "sk-2" not in str(e.value)
    sent.clear()
    ko.delete_variable("BROKER_DEMO__MISSING")
    assert [t for t, _ in sent] == ["ListVariables"]


def test_protonpass_existing_session_is_kept_or_replaced(pp):
    os.makedirs(pp.cfg.pass_session_dir, exist_ok=True)
    session = os.path.join(pp.cfg.pass_session_dir, "session")
    open(session, "w").write("ok")                       # logged in earlier (another process)
    assert "Homelab" in pp.selftest()                     # "Already authenticated" is fine
    open(session, "w").write("expired")                   # session there but no longer valid
    assert pp.resolve({"A": "pass://Homelab/OpenAI/api_key"}) == {"A": "sk-live-123"}
    calls = open(os.path.join(pp.cfg.pass_session_dir, "calls")).read()
    assert "logout --force" in calls


def test_httpx_request_logs_are_quiet():
    import logging
    import subprocess as sp
    import sys
    code = ("import os,sys,logging; os.environ.update({k:'1' for k in ['BROKER_TOKEN','TELEGRAM_BOT_TOKEN',"
            "'TELEGRAM_CHAT_ID','GITHUB_APP_ID','GITHUB_INSTALLATION_ID','KOMODO_API_KEY','KOMODO_API_SECRET',"
            "'KOMODO_GIT_ACCOUNT','TRUENAS_API_KEY']}); os.environ['GITHUB_APP_KEY_FILE']=sys.argv[1];"
            "import broker; broker.Config=lambda: (_ for _ in ()).throw(SystemExit(0)); "
            "\ntry: broker.main()\nexcept SystemExit: pass\n"
            "print(logging.getLogger('httpx').level)")
    out = sp.run([sys.executable, "-c", code, __file__], capture_output=True, text=True,
                 cwd=os.path.dirname(os.path.abspath(__file__)))
    assert out.stdout.strip().endswith(str(logging.WARNING)), out.stderr


def test_unreadable_new_reference_is_refused_before_asking(env):
    env["gh"].files["secrets.env"] = "OPENAI_API_KEY=pass://Homelab/OpenAI/value\n"

    def boom(refs):
        raise RuntimeError("could not read pass://Homelab/OpenAI/value (for OPENAI_API_KEY): "
                           "Error: Field does not exist: value")
    env["vault"].resolve = boom
    res = deploy(env)
    assert res["status"] == "refused" and "Ben wasn't asked" in res["message"]
    assert "Field does not exist" in res["problems"][0]
    assert env["tg"].asked == {} and env["ko"].deployed == []


# ---- stuck deploys

def test_restart_fails_deploys_that_were_running(env):
    rid = env["store"].new_request("deploy", "demo", {})
    env["store"].update(rid, status="working", decided=time.time())
    with pytest.raises(b.BrokerError, match="already running"):
        env["br"].deploy("demo")
    env["br"].recover()
    assert env["store"].get(rid)["status"] == "failed"
    assert "restarted" in env["store"].get(rid)["message"]
    assert deploy(env)["status"] == "deployed"


def test_stuck_deploy_is_replaced_after_45_minutes(env):
    rid = env["store"].new_request("deploy", "demo", {})
    env["store"].update(rid, status="working", decided=time.time() - b.DEPLOY_STUCK_AFTER - 1)
    assert deploy(env)["status"] == "deployed"
    assert env["store"].get(rid)["status"] == "failed"
    assert "stuck" in env["store"].get(rid)["message"]
