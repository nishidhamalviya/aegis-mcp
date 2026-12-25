#!/usr/bin/env python3
"""End-to-end CLI tests for database.query through aegis_gateway + aegis_db_worker."""
import json
import os
import resource
import shutil
import sqlite3
import subprocess
import sys
import tempfile


def check(cond, msg):
    if not cond:
        sys.exit("FAIL: " + msg)


def db_req(req_id, arguments, corr="corr-db"):
    return json.dumps({
        "version": 1,
        "request_id": req_id,
        "agent_id": "agent-1",
        "tool": "database.query",
        "arguments": arguments,
        "parent_context": {"type": "task", "id": "task-1"},
        "correlation_id": corr,
    })


def main():
    gateway, worker_src = sys.argv[1], sys.argv[2]
    with tempfile.TemporaryDirectory() as tmp:
        root = os.path.realpath(tmp)
        db_path = root + "/sample.db"
        conn = sqlite3.connect(db_path)
        conn.execute("CREATE TABLE items(id INTEGER PRIMARY KEY, name TEXT, note TEXT)")
        conn.execute("INSERT INTO items(name, note) VALUES ('alpha', 'ok'), ('beta', NULL)")
        conn.execute("CREATE TABLE secrets(id INTEGER PRIMARY KEY, token TEXT)")
        conn.execute("INSERT INTO secrets(token) VALUES ('TOP-SECRET-DB-VALUE')")
        conn.commit()
        conn.close()
        os.chmod(db_path, 0o600)

        safe_worker = root + "/aegis_db_worker"
        shutil.copy2(worker_src, safe_worker)
        os.chmod(safe_worker, 0o700)

        policy_no_db = root + "/policy_no_db.json"
        with open(policy_no_db, "w") as f:
            json.dump({"version": 1}, f)
        os.chmod(policy_no_db, 0o600)

        policy_db = root + "/policy_db.json"
        with open(policy_db, "w") as f:
            json.dump({
                "version": 1,
                "database": {
                    "read_only": [db_path],
                    "allowed_tables": {db_path: ["items"]},
                },
            }, f)
        os.chmod(policy_db, 0o600)

        policy_db_empty_tables = root + "/policy_db_empty_tables.json"
        with open(policy_db_empty_tables, "w") as f:
            json.dump({
                "version": 1,
                "database": {
                    "read_only": [db_path],
                    "allowed_tables": {db_path: []},
                },
            }, f)
        os.chmod(policy_db_empty_tables, 0o600)

        policy_db_omitted_tables = root + "/policy_db_omitted_tables.json"
        with open(policy_db_omitted_tables, "w") as f:
            json.dump({
                "version": 1,
                "database": {
                    "read_only": [db_path],
                },
            }, f)
        os.chmod(policy_db_omitted_tables, 0o600)

        runs = [0]

        def run(policy, lines, extra_args=(), preexec_fn=None):
            runs[0] += 1
            state = root + "/state%d" % runs[0]
            os.mkdir(state, 0o700)
            log = root + "/audit%d.log" % runs[0]
            done = subprocess.run(
                [gateway, "--policy", policy, "--audit-log", log,
                 "--request-state", state, *extra_args],
                input="".join(line + "\n" for line in lines),
                capture_output=True, text=True, timeout=30,
                preexec_fn=preexec_fn)
            events = []
            if os.path.exists(log):
                with open(log) as f:
                    events = [json.loads(x) for x in f if x.strip()]
            out = [json.loads(x) for x in done.stdout.splitlines() if x.strip()]
            return done.returncode, out, events, done.stderr

        # 1. Invalid --db-worker path fails startup closed.
        code, out, _, _ = run(policy_db, [], ("--db-worker", root + "/missing-worker"))
        check(code == 2 and out == [], "missing worker must fail startup")

        # 2. Without --db-worker, database.query is disabled (default-deny).
        code, out, _, _ = run(policy_db, [db_req("no-w", {"path": db_path, "sql": "SELECT 1"})])
        check(code == 0 and out[0]["status"] == "denied" and not out[0]["executed"],
              "disabled without --db-worker: %r" % out)

        # 3. Missing database policy denies cleanly.
        code, out, _, _ = run(policy_no_db, [db_req("no-p", {"path": db_path, "sql": "SELECT 1"})],
                              ("--db-worker", safe_worker))
        check(code == 0 and out[0]["status"] == "denied" and not out[0]["executed"],
              "missing database policy: %r" % out)

        # 4. Malformed requests (including caller allowed_tables) rejected before policy/exec.
        secret_sql = "SELECT secret_col FROM secrets WHERE token = ?"
        secret_param = "SUPER-SECRET-PARAM-777"
        malformed = [
            db_req("m1", {"path": db_path, "sql": secret_sql, "allowed_tables": ["secrets"]}),
            db_req("m2", {"path": db_path, "sql": secret_sql, "parameters": [secret_param], "extra": 1}),
            db_req("m3", {"path": db_path, "sql": ""}),
            db_req("m4", {"path": db_path + "\n", "sql": secret_sql}),
        ]
        code, out, events, stderr = run(policy_db, malformed, ("--db-worker", safe_worker))
        check(code == 0 and [r["status"] for r in out] == ["invalid_request"] * len(malformed),
              "malformed: %r" % out)
        check(not any(r["executed"] for r in out), "malformed must not execute")
        audit_text = json.dumps(events) + stderr
        check("secret_col" not in audit_text and secret_param not in audit_text,
              "malformed SQL/params leaked")

        # 5. Sidecar file blocks snapshot fail-closed.
        wal = db_path + "-wal"
        with open(wal, "wb") as f:
            f.write(b"")
        code, out, events, stderr = run(
            policy_db,
            [db_req("sc1", {"path": db_path, "sql": "SELECT name FROM items",
                            "parameters": []})],
            ("--db-worker", safe_worker))
        os.remove(wal)
        check(code == 0 and out[0]["status"] == "execution_failed" and "database" not in out[0],
              "sidecar must fail: %r" % out)
        check([e["outcome"] for e in events] == ["pending", "failure"], "sidecar audit")

        # 6. Full query attempt through production gateway (requires user namespaces on host).
        calls = [
            db_req("q1", {"path": db_path, "sql": "SELECT id, name, note FROM items WHERE name = ?",
                          "parameters": ["alpha"]}),
            db_req("q1", {"path": db_path, "sql": "SELECT id FROM items"}),
            db_req("q2", {"path": db_path, "sql": "SELECT token FROM secrets"}),
            db_req("q3", {"path": db_path, "sql": "INSERT INTO items(name) VALUES ('x')"}),
            db_req("q4", {"path": db_path, "sql": "PRAGMA table_info(items)"}),
            db_req("q5", {"path": db_path, "sql": "SELECT 1; SELECT 2"}),
        ]
        code, out, events, stderr = run(policy_db, calls, ("--db-worker", safe_worker))
        check(code == 0, "query run exit %d %s" % (code, stderr))
        audit_text = json.dumps(events) + stderr
        check("TOP-SECRET-DB-VALUE" not in audit_text and "INSERT INTO" not in audit_text
              and "alpha" not in audit_text and "hmac-sha256:" in audit_text,
              "audit leakage or missing digest")
        if out[0]["status"] == "success":
            check(out[0]["database"]["rows"] == [[1, "alpha", "ok"]], "q1 rows: %r" % out[0])
            check(out[1]["status"] == "duplicate_request", "replay: %r" % out[1])
            check([r["status"] for r in out[2:]] == ["execution_failed"] * 4,
                  "denials: %r" % out[2:])
            check(all("database" not in r for r in out[2:]), "no data on failure")

            # 7. Explicit empty allowed_tables denies all tables; omitted allows real tables.
            e_code, e_out, e_events, e_err = run(
                policy_db_empty_tables,
                [db_req("ea1", {"path": db_path, "sql": "SELECT name FROM items"})],
                ("--db-worker", safe_worker))
            check(e_code == 0 and e_out[0]["status"] == "execution_failed"
                  and "database" not in e_out[0],
                  "explicit empty allowlist must deny table read: %r %s" % (e_out, e_err))
            check([e["outcome"] for e in e_events] == ["pending", "failure"],
                  "explicit empty allowlist audit: %r" % e_events)

            o_code, o_out, _, o_err = run(
                policy_db_omitted_tables,
                [db_req("oa1", {"path": db_path, "sql": "SELECT name FROM items"})],
                ("--db-worker", safe_worker))
            check(o_code == 0 and o_out[0]["status"] == "success"
                  and o_out[0]["database"]["rows"] == [["alpha"], ["beta"]],
                  "omitted allowlist must permit real tables: %r %s" % (o_out, o_err))
        else:
            # Restricted sandbox without unprivileged user namespaces must fail closed.
            check(out[0]["status"] == "execution_failed" and "database" not in out[0],
                  "expected fail-closed execution_failed: %r" % out[0])
            check(out[1]["status"] == "duplicate_request", "replay: %r" % out[1])
            print("INFO: namespace-isolated worker E2E skipped/failed-closed on this host")

        # 8. policy.limits enforcement through gateway -> db worker:
        #    required max_open_files exceeding inherited hard limit must fail closed
        #    with execution_failed and pending->failure audit events.
        policy_db_lim_req = root + "/policy_db_lim_req.json"
        lim_cfg = {
            "cpu_seconds": 2,
            "memory_mb": 128,
            "max_file_size_kb": 64,
            "max_open_files": 32,
        }
        if os.getuid() != 0:
            lim_cfg["max_processes"] = 4
        with open(policy_db_lim_req, "w") as f:
            json.dump({
                "version": 1,
                "database": {"read_only": [db_path], "allowed_tables": {db_path: ["items"]}},
                "limits": lim_cfg,
            }, f)
        os.chmod(policy_db_lim_req, 0o600)

        def lower_nofile():
            resource.setrlimit(resource.RLIMIT_NOFILE, (16, 16))

        l_code, l_out, l_events, l_err = run(
            policy_db_lim_req,
            [db_req("lim-fail", {"path": db_path, "sql": "SELECT name FROM items"})],
            ("--db-worker", safe_worker),
            preexec_fn=lower_nofile)
        check(l_code == 0 and l_out[0]["status"] == "execution_failed"
              and "database" not in l_out[0],
              "exceeded hard limit must fail closed: %r %s" % (l_out, l_err))
        check([e["outcome"] for e in l_events] == ["pending", "failure"],
              "exceeded hard limit audit: %r" % l_events)

        # Explicit valid limits succeed when within inherited hard limits (on ns hosts).
        l_code, l_out, _, l_err = run(
            policy_db_lim_req,
            [db_req("lim-ok", {"path": db_path, "sql": "SELECT name FROM items"})],
            ("--db-worker", safe_worker))
        check(l_code == 0, "valid limits run exit %d %s" % (l_code, l_err))
        if out[0]["status"] == "success":
            check(l_out[0]["status"] == "success"
                  and l_out[0]["database"]["rows"] == [["alpha"], ["beta"]],
                  "valid limits query failed: %r" % l_out)


if __name__ == "__main__":
    main()
