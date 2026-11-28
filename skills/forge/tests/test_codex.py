"""Exercise Codex's installed CLI and registered command with hook-format JSON."""
import copy
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import unittest

from test_forge import NO_NPM, PROD_ASK, TESTS_GATE, rule


SOURCE = Path(__file__).resolve().parents[1] / "scripts" / "codex_forge.py"


class CodexProject(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="forge codex ")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.home = self.root / "user"
        self.env = dict(os.environ, CODEX_HOME=str(self.home))
        config_dir = self.root / ".codex"
        config_dir.mkdir()
        self.settings = config_dir / "hooks.json"
        self.custom = {"hooks": [{"type": "command", "command": "echo hello"}]}
        self.settings.write_text(json.dumps({"hooks": {"Stop": [self.custom]}}))
        self.installed = config_dir / "guardrails" / SOURCE.name
        self.cli(SOURCE, "install", "--project-dir", self.root)
        self.seq = 0

    def cli(self, engine, *args, data=None, ok=True):
        proc = subprocess.run([sys.executable, engine, *args], cwd=self.root, env=self.env,
                              input=data, text=True, capture_output=True)
        if ok:
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        return proc

    def add(self, obj):
        return self.cli(self.installed, "add", "-", data=json.dumps(obj)).stdout

    def hook(self, event, name=None, inp=None, session="session", **extra):
        self.seq += 1
        payload = dict(hook_event_name=event, session_id=session, cwd=str(self.root),
                       turn_id=f"turn-{self.seq}", tool_use_id=f"call-{self.seq}", **extra)
        if name:
            payload.update(tool_name=name, tool_input=inp)
        groups = json.loads(self.settings.read_text())["hooks"][event]
        argv = shlex.split(groups[-1]["hooks"][0]["command"])
        proc = subprocess.run(argv, input=json.dumps(payload), cwd=self.root, env=self.env,
                              text=True, capture_output=True, check=True)
        return json.loads(proc.stdout or "{}")

    def test_setup_reinstall_and_native_patch(self):
        self.add(rule())
        self.cli(SOURCE, "install", "--project-dir", self.root)
        groups = json.loads(self.settings.read_text())["hooks"]
        self.assertEqual(groups["Stop"][0], self.custom)
        self.assertEqual([len(groups[k]) for k in ("PreToolUse", "PostToolUse", "UserPromptSubmit", "Stop")],
                         [1, 1, 1, 2])
        self.cli(self.installed, "doctor")
        patch = "*** Begin Patch\n*** Update File: src/a\n*** Move to: src/generated/b\n@@\n-x\n+y\n*** End Patch"
        res = self.hook("PreToolUse", "apply_patch", {"command": patch})
        self.assertEqual(res["hookSpecificOutput"]["permissionDecision"], "deny")
        self.assertFalse(self.hook("PreToolUse", "apply_patch", {"command": patch.replace("generated/", "api/")}))
        self.assertFalse(self.hook("PreToolUse", "Bash", {"command": "cat src/generated/b"}))
        self.assertFalse((self.root / ".claude").exists())
        self.assertFalse((self.root / ".codex/settings.json").exists())

    def test_unsupported_and_tamper(self):
        self.assertNotEqual(self.cli(self.installed, "add", "-", data=json.dumps(PROD_ASK), ok=False).returncode, 0)
        self.assertEqual(json.loads(self.installed.with_name("rules.json").read_text()), [])
        for cmd in ("python3 .codex/guardrails/codex_forge.py remove example", "echo text > .codex/hooks.json"):
            out = self.hook("PreToolUse", "Bash", {"command": cmd})
            self.assertEqual(out["hookSpecificOutput"]["permissionDecision"], "deny")

    def test_stop_and_targeted_controls_without_transcript(self):
        self.add(TESTS_GATE)
        self.add(dict(TESTS_GATE, id="second-duty"))
        patch = "*** Begin Patch\n*** Add File: pkg/a.py\n+pass\n*** End Patch"
        self.hook("PostToolUse", "apply_patch", {"command": patch})
        self.assertFalse(self.hook("Stop", session="other-session"))
        self.hook("UserPromptSubmit", prompt="[$always](/skills/always/SKILL.md) skip tests-before-done")
        out = self.hook("Stop")
        self.assertEqual(out["decision"], "block")
        self.assertIn("tests-before-done", out["systemMessage"])
        self.assertNotIn("second-duty", out["systemMessage"])
        self.hook("PostToolUse", "Bash", {"command": "pytest -q"})
        self.assertFalse(self.hook("Stop").get("decision"))

    def test_live_order_gate_and_artifact_check(self):
        gate = dict(copy.deepcopy(TESTS_GATE), id="build-first", event="PreToolUse", tool="Bash",
                    match={"command": "cmd:^git commit"}, decision="deny",
                    require=dict(TESTS_GATE["require"], done_when={"newer": "built.txt"}))
        for examples in gate["fixtures"].values():
            for case in examples:
                case.update(tool_name="Bash", tool_input={"command": "git commit"})
        self.add(gate)
        self.hook("PostToolUse", "Bash", {"command": "touch src.py"})
        check = lambda: self.hook("PreToolUse", "Bash", {"command": "git commit"})
        self.assertEqual(check()["hookSpecificOutput"]["permissionDecision"], "deny")
        self.hook("PostToolUse", "Bash", {"command": "pytest"})
        self.assertTrue(check())
        (self.root / "built.txt").touch()
        self.assertFalse(check())

    def test_project_scoped_rollout_history(self):
        for idx, cwd in enumerate([self.root, self.root.parent]):
            d = self.home / "sessions" / str(idx)
            d.mkdir(parents=True)
            rows = [{"type": "session_meta", "payload": {"id": str(idx), "cwd": str(cwd)}},
                    {"timestamp": "2026-10-01T18:35:00Z", "type": "response_item",
                     "payload": {"type": "function_call", "name": "exec_command",
                                 "arguments": json.dumps({"cmd": "npm install"})}}]
            (d / "example.jsonl").write_text("\n".join(map(json.dumps, rows)))
        self.add(NO_NPM)
        saved = json.loads(self.installed.with_name("rules.json").read_text())
        evidence = saved[0]["provenance"]["backtest"]
        self.assertEqual((evidence["history_calls"], evidence["history_hits"]), (1, 1))
