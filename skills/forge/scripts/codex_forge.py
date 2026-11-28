#!/usr/bin/env python3
"""Guardrail Forge for local Codex. Run install --project-dir DIR once per project."""
import contextlib
import datetime
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import sqlite3
import sys
import tempfile

import forge


SCRIPT = Path(__file__).resolve()
EVENTS = ("PreToolUse", "PostToolUse", "UserPromptSubmit", "Stop")


@contextlib.contextmanager
def edit_lock(directory):
    """Serialize project setup and rule changes across local Codex sessions."""
    fd = os.open(directory, os.O_RDONLY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def forge_handler(handler):
    if handler.get("type") != "command":
        return False
    try:
        words = shlex.split(handler.get("command", ""))
    except ValueError:
        return False  # Leave another provider's shell syntax alone.
    return (len(words) == 3 and words[0] == "python3" and words[2] == "hook"
            and Path(words[1]).parts[-3:] == (".codex", "guardrails", SCRIPT.name))


def install(base):
    config = base.parent / "hooks.json"
    settings = forge.load_json(config, {})
    hooks = settings.setdefault("hooks", {})
    command = shlex.join(["python3", str(base / SCRIPT.name), "hook"])
    for event in EVENTS:
        groups = hooks.setdefault(event, [])
        # On a moved checkout, replace our old absolute path in place.
        existing = next((handler for group in groups if group.get("matcher") in (None, "", "*")
                         for handler in group.get("hooks", []) if forge_handler(handler)), None)
        if existing:
            existing["command"] = command
        else:
            groups.append({"hooks": [{"type": "command", "command": command, "timeout": 30}]})
    corpus = SCRIPT.parent.parent / "reference" / "corpus.json"
    for src in (SCRIPT, SCRIPT.with_name("forge.py"), corpus if corpus.exists() else SCRIPT.with_name("corpus.json")):
        dest = base / src.name
        if src != dest and (not dest.exists() or src.read_bytes() != dest.read_bytes()):
            with tempfile.NamedTemporaryFile(dir=base, delete=False) as tmp:
                tmp.write(src.read_bytes())
            os.replace(tmp.name, dest)
    if not (base / "rules.json").exists():
        forge.write_json(str(base / "rules.json"), [])
    ignore = base / ".gitignore"
    lines = ignore.read_text().splitlines() if ignore.exists() else []
    missing = [name for name in ("ledger*.jsonl", "events.sqlite3*", "__pycache__/") if name not in lines]
    if missing:
        ignore.write_text("\n".join(lines + missing) + "\n")
    if settings != forge.load_json(config, {}):
        forge.write_json(str(config), settings)
    print(f"Installed at {base}. Open /hooks in a trusted Codex project and review the four Forge hooks.")
    return 0


def calls(name, inp):
    """Map the Codex hook wire format to the shared rule vocabulary, one edit per patch target."""
    if name != "apply_patch":
        return [(name, inp)]
    parts = re.split(r"^\*\*\* (Add File|Update File|Delete File|Move to): (.+?)\r?$",
                     inp.get("command", ""), flags=re.M)
    edits = []
    for kind, path, body in zip(parts[1::3], parts[2::3], parts[3::3]):
        text = "\n".join(line[1:] for line in body.splitlines() if line.startswith("+"))
        tool = "Write" if kind == "Add File" else "Edit"
        edits.append((tool, {"file_path": path, "content" if tool == "Write" else "new_string": text}))
    return edits


def unsupported(rule):
    req = rule.get("require") or {}
    fields = [k for k in ("permission_deny", "sandbox", "run", "unknown_writes") if rule.get(k)]
    if rule.get("decision") == "ask":
        fields.append("ask")
    if (req.get("done_when") or {}).get("command"):
        fields.append("done_when.command")
    if any(s.get("replying_to") for s in forge.specs(req.get("after"))):
        fields.append("replying_to")
    return ["Unsupported in Codex rules: " + ", ".join(fields)] if fields else []


def rollout_actions(item):
    name = item.get("name", "").split(".")[-1]
    if name == "apply_patch" and item["type"] == "custom_tool_call":
        return calls(name, {"command": item.get("input", "")})
    try:
        inp = json.loads(item.get("arguments", "{}"))
    except (ValueError, TypeError):
        return []
    if not isinstance(inp, dict):
        return []
    if name == "exec_command":
        args = {"command": inp.get("cmd", "")}
        if isinstance(inp.get("workdir"), str):
            args["workdir"] = inp["workdir"]
        return [("Bash", args)]
    if name == "apply_patch":
        return calls(name, {"command": inp.get("patch", "")})
    return [(name, inp)]


def user_text(text):
    """Normalize typed and skill-picker invocations for the shared targeted-control parser."""
    return re.sub(r"^\s*(?:\[\$always\]\([^)]*\)|\$always)(?=\s|$)", "/always", text, flags=re.I)


def history(args, text):
    """Best-effort replay of available project-local actions in Codex JSONL rollout history."""
    root = Path(os.environ["CLAUDE_PROJECT_DIR"])
    home = Path(os.environ.get("CODEX_HOME") or Path.home() / ".codex")
    folder = Path(forge.arg_value(args, "--transcripts", str(home / "sessions")))
    found, seen_calls = [], set()
    for path in sorted(folder.rglob("*.jsonl"), reverse=True):
        try:
            with path.open(encoding="utf-8") as stream:
                first = json.loads(next(stream, "{}"))
                if not isinstance(first, dict) or first.get("type") != "session_meta":
                    continue
                meta = first.get("payload")
                if not isinstance(meta, dict) or not meta.get("cwd"):
                    continue
                cwd = Path(meta["cwd"]).resolve()
                if root != cwd and root not in cwd.parents:
                    continue
                session = meta.get("id") or path.stem
                batch = []
                for line in stream:
                    try:
                        row = json.loads(line)
                    except ValueError:
                        continue
                    if not isinstance(row, dict) or not isinstance(row.get("payload"), dict):
                        continue
                    item = row["payload"]
                    kind = item.get("type")
                    ts = row.get("timestamp", "")
                    if row.get("type") == "event_msg" and text and kind in ("user_message", "agent_message"):
                        who = "@user" if kind == "user_message" else "@claude"
                        message = item.get("message", "")
                        actions = [(who, {"text": user_text(message) if who == "@user" else message})]
                    elif row.get("type") == "response_item" and kind in ("custom_tool_call", "function_call"):
                        call_id = item.get("call_id")
                        if call_id and call_id in seen_calls:
                            continue
                        if call_id:
                            seen_calls.add(call_id)
                        actions = rollout_actions(item)
                    else:
                        continue
                    for name, inp in actions:
                        workdir = cwd / inp["workdir"] if name == "Bash" and inp.get("workdir") else cwd
                        batch.append((ts[:10], session, str(workdir), name, inp, forge.local_time(ts)))
                found.extend(batch)
        except (OSError, ValueError):
            continue
        if len(found) >= forge.MAX_BACKTEST_CALLS:
            break
    found.sort(key=lambda entry: entry[-1] or datetime.datetime.min)
    return found[-forge.MAX_BACKTEST_CALLS:]


def classify(rule, actions, cwd):
    """Keep only duty transitions. The local journal never needs commands, patch bodies or chat text."""
    req = rule["require"]
    result = (req.get("done_when") or {}).get("newer")
    kinds = []
    for name, inp in actions:
        control = forge.control((name, inp), rule["id"])
        if control:
            kinds.append(control[0])
        elif not name.startswith("@") and forge.any_matches(req["ran"], name, inp, cwd):
            kinds.append("ran")
        elif forge.any_matches(req.get("after"), name, inp, cwd) and not (
                result and forge.writes_to((name, inp), result, cwd)):
            kinds.append("after")
    return kinds


def duty_events(db, session, rule, actions, cwd, event, token, now):
    # Include rule contents so removing/redefining an ID starts with its own history.
    key = hashlib.sha256(json.dumps(rule, sort_keys=True).encode()).hexdigest()
    if event != "PreToolUse":
        for idx, kind in enumerate(classify(rule, actions, cwd)):
            db.execute("INSERT OR IGNORE INTO events VALUES (?, ?, ?, ?, ?, ?)",
                       (session, key, token, idx, kind, now.isoformat()))
    if event != rule["event"]:
        return []
    rows = db.execute("SELECT rowid, kind, ts FROM events WHERE session=? AND rule=? ORDER BY rowid",
                      (session, key))
    events = []
    for rowid, kind, ts in rows:
        if kind in ("after", "ran"):
            label = "matching trigger" if kind == "after" else "matching task command"
            events.append((kind, {"text": label, "event": rowid}, forge.local_time(ts)))
        else:
            events.append(("@user", {"text": f"/always {kind} {rule['id']}"}, forge.local_time(ts)))
    return events


def feedback(event, message):
    if event == "Stop":
        return {"decision": "block", "reason": message}
    if event == "PreToolUse":
        return {"hookSpecificOutput": {"hookEventName": event, "permissionDecision": "deny",
                                      "permissionDecisionReason": message}}
    return {"hookSpecificOutput": {"hookEventName": event, "additionalContext": message}}


def dispatch(payload):
    event = payload["hook_event_name"]
    cwd = payload.get("cwd") or os.getcwd()
    inp = payload.get("tool_input") or {}
    if not isinstance(inp, dict):
        inp = {"input": inp}
    if event == "UserPromptSubmit":
        actions = [("@user", {"text": user_text(payload.get("prompt", ""))})]
    elif event == "Stop":
        actions = [("@claude", {"text": payload.get("last_assistant_message") or ""})]
    else:
        actions = calls(payload["tool_name"], inp)
        if not actions:
            return feedback(event, "Forge could not read the paths in this patch.")
    if payload.get("tool_name") == "Bash" and isinstance(inp.get("workdir"), str):
        cwd = os.path.join(cwd, inp["workdir"])
    p = forge.paths()
    if not Path(p["rules"]).is_file():
        raise ValueError("Missing project rules.json")
    rules = forge.load_rules(p)
    for rule in rules:
        errors = unsupported(rule)
        if errors:
            raise ValueError(f"{rule['id']}: {errors[0]}")
    if event == "PreToolUse":
        for name, args in actions:
            reason = forge.tamper_reason(name, args, cwd, codex=True)
            if reason:
                return feedback(event, f"Guardrail configuration needs a manual change by the user: {reason[0]}.")
    session = payload["session_id"]
    now = datetime.datetime.now()
    token = payload.get("tool_use_id") or payload.get("turn_id") or now.isoformat()
    token = f"{event}/{token}"
    duties = [r for r in rules if r.get("require") and not r.get("disabled")]
    memo = forge.duty_memo(forge.ledger_read(p), session) if any(r["event"] == event for r in duties) else None
    messages, notes = [], []
    with contextlib.ExitStack() as stack:
        if duties:
            db = stack.enter_context(contextlib.closing(sqlite3.connect(Path(p["dir"]) / "events.sqlite3")))
            stack.enter_context(db)
            db.execute("CREATE TABLE IF NOT EXISTS events (session, rule, token, idx, kind, ts,"
                       " UNIQUE(session, rule, token, idx))")
        for rule in rules:
            if rule.get("disabled"):
                continue
            current = dict(payload, cwd=cwd, _now=now, _always_command="$always")
            if rule.get("require"):
                current["_live_events"] = duty_events(db, session, rule, actions, cwd, event, token, now)
                # Evaluate the shared duty state machine over the projected event stream.
                req = dict(rule["require"], ran={"tool": "ran"})
                if "after" in req:
                    req["after"] = {"tool": "after"}
                rule = dict(rule, require=req)
            if rule["event"] != event:
                continue
            for name, args in actions:
                current.update(tool_name=name, tool_input=args)
                fired, out = forge.evaluate([rule], event, current, builtin=False, memo=memo)
                if out:
                    for entry in out.get("_log", []):
                        forge.ledger_append(p, dict(entry, event=event, session=session))
                    if out.get("systemMessage"):
                        notes.append(out["systemMessage"])
                if fired:
                    matched = fired[0]
                    messages.append(f"[guardrail {rule['id']}] {matched['message']}")
                    forge.ledger_append(p, {"kind": "fire", "rule": rule["id"], "event": event,
                                            "session": session, "decision": matched["decision"],
                                            "input": forge.summarise(name, args), "due": matched.get("_due")})
                    break
    out = feedback(event, "\n".join(messages)) if messages else {}
    if notes:
        out["systemMessage"] = "\n".join(notes)
    return out


def main(argv):
    if not argv:
        return forge.fail(__doc__)
    cmd, args = argv[0], argv[1:]
    if cmd == "install":
        base = Path(forge.arg_value(args, "--project-dir", os.getcwd())).resolve() / ".codex" / "guardrails"
        base.mkdir(parents=True, exist_ok=True)
        with edit_lock(base):
            return install(base)
    installed = SCRIPT.parent.parts[-2:] == (".codex", "guardrails")
    root = SCRIPT.parents[2] if installed else Path(forge.arg_value(args, "--project-dir", os.getcwd())).resolve()
    os.environ["CLAUDE_PROJECT_DIR"] = str(root)  # the shared engine's project-relative matching base
    if cmd == "backtest":
        return forge.cmd_backtest([*args, "--project-dir", str(root)], history)
    if cmd == "harvest":
        items = [(date, sid, inp["text"]) for date, sid, _, name, inp, _ in history(args, True)
                 if name == "@user" and forge.CORRECTION_RE.search(inp["text"])]
        return forge.cmd_harvest(args, items)
    if not installed:
        return forge.fail("Install in the project first, then run .codex/guardrails/codex_forge.py.")
    if cmd == "hook":
        payload = json.load(sys.stdin)
        try:
            out = dispatch(payload)
        except (OSError, ValueError, TypeError, AttributeError, KeyError, sqlite3.Error, forge.RulesUnreadable) as exc:
            # Stop errors are advisory so a broken configuration cannot trap the user in a loop.
            msg = f"Guardrail Forge needs attention: {exc}. Run codex_forge.py doctor."
            out = feedback("PreToolUse", msg) if payload["hook_event_name"] == "PreToolUse" else {"systemMessage": msg}
        if out:
            print(json.dumps(out))
        return 0
    if cmd in ("add", "remove"):
        with edit_lock(SCRIPT.parent):
            if cmd == "add":
                return forge.cmd_add(args, history, unsupported)
            return forge.cmd_remove(args, manage_settings=False)
    if cmd == "doctor":
        path = SCRIPT.parents[1] / "hooks.json"
        hooks = forge.load_json(path, {}).get("hooks", {})
        command = shlex.join(["python3", str(SCRIPT), "hook"])
        missing = [event for event in EVENTS if not any(
            h.get("command") == command for g in hooks.get(event, []) for h in g.get("hooks", []))]
        if missing:
            return forge.fail(f"Missing registrations in {path}: {', '.join(missing)}. Run install again.")
        rules = forge.load_json(forge.paths()["rules"], None)
        if not isinstance(rules, list):
            return forge.fail("rules.json must contain a list of rules")
        ids = set()
        for rule in rules:
            errors = forge.validate(rule, ids) or unsupported(rule)
            if errors:
                return forge.fail(", ".join(errors))
            ids.add(rule["id"])
        print(f"Found four hook registrations in {path}. Check enabled and trusted status in /hooks.")
        return forge.cmd_test(args)
    if cmd == "list":
        return forge.cmd_list(args, always_command="$always")
    if cmd in ("test", "audit", "split", "version"):
        return forge.main(argv)
    return forge.fail(f"Unknown Codex command {cmd!r}")


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except (OSError, ValueError, TypeError, AttributeError) as error:
        sys.exit(forge.fail(str(error)))
