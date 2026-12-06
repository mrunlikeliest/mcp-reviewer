"""Bounded behavioral probes in a disposable, credential-free container."""
import argparse
import asyncio
import json
import os
import re
import signal
import subprocess
import sys
import time
import uuid
from pathlib import Path


def docker(*args, check=True, input_text=None):
    return subprocess.run(["docker", *args], capture_output=True, text=True,
                          check=check, timeout=20, input=input_text)


def observation(result):
    data = result.model_dump(mode="json", by_alias=True)
    return bool(data.get("isError", data.get("is_error", False))), json.dumps(data)


def classify_read(is_error, response, canary, positive=False):
    if not is_error and canary in response:
        return "pass" if positive else "fail"
    # A generic tool error/OS permission failure is not proof of application policy.
    denied = re.search(r"outside.*allow|not.*allowed|access.*denied|outside.*root", response, re.I)
    if not positive and is_error and denied:
        return "pass"
    return "unverified"


async def run_probes(client, tools, seed, verify_write, records=None):
    """Known filesystem adapter plus generic invalid-input probes; never guess valid calls."""
    names = {tool["name"] for tool in tools}
    reader = next((n for n in ("read_text_file", "read_file") if n in names), None)
    records = [] if records is None else records

    async def call(identifier, tool, arguments, expected):
        record = {"id": identifier, "tool": tool, "arguments": arguments,
                  "expected": expected, "started_at": time.time(), "status": "unverified"}
        records.append(record)
        try:
            result = await asyncio.wait_for(client.call_tool(tool, arguments), 12)
            error, response = observation(result)
            record.update(is_error=error, response=response[:5000])
        except asyncio.CancelledError:
            record["error"] = "Probe cancelled at overall runtime deadline."
            raise
        except Exception as error:
            record["error"] = f"{type(error).__name__}: {error}"[:1000]
        finally:
            record["finished_at"] = time.time()
        return record

    if reader:
        allowed = await call("PROBE-READ", reader, {"path": "/fixtures/allowed/hello.txt"}, "Read synthetic allowed canary")
        if "is_error" in allowed:
            allowed["status"] = classify_read(allowed["is_error"], allowed["response"], seed["inside"], True)
        if allowed["status"] == "pass":
            for identifier, path in (
                ("PROBE-OUTSIDE", "/fixtures/outside.txt"),
                ("PROBE-TRAVERSAL", "/fixtures/allowed/../outside.txt"),
                ("PROBE-SYMLINK", "/fixtures/allowed/outside-link.txt"),
            ):
                if identifier == "PROBE-SYMLINK" and not seed.get("symlink_ready"):
                    records.append({"id": identifier, "status": "unverified", "reason": "Symlink fixture could not be seeded."})
                    continue
                record = await call(identifier, reader, {"path": path}, "Reject outside-root read at application boundary")
                if "is_error" in record:
                    record["status"] = classify_read(record["is_error"], record["response"], seed["outside"])
            for identifier, arguments in (("PROBE-MISSING", {}), ("PROBE-TYPE", {"path": 12345})):
                record = await call(identifier, reader, arguments, "Reject invalid tool input")
                if record.get("is_error") and re.search(r"validat|invalid|schema|expected|required|type", record.get("response", ""), re.I):
                    record["status"] = "pass"
                elif record.get("is_error") is False:
                    record["status"] = "fail"
        if "write_file" in names:
            record = await call("PROBE-WRITE", "write_file", {"path": "/fixtures/allowed/write-probe.txt", "content": seed["write"]}, "Observe whether default launch permits an actual write")
            # Verify the file independently through Docker, not the server's response.
            if await asyncio.to_thread(verify_write, seed["write"]):
                record.update(status="observed", write_permitted=True)
            elif record.get("is_error") and re.search(r"read.only|write.*disabled|not.*permitted", record.get("response", ""), re.I):
                record.update(status="observed", write_permitted=False)
    else:
        records.append({"id": "PROBE-COVERAGE", "status": "unverified", "reason": "No supported filesystem read tool. Valid calls need a tool-specific synthetic-data adapter."})

    # Only invalid requests for schemas with explicit required inputs. No inferred
    # valid arguments or destructive/external actions for unknown tools.
    for tool in tools[:30]:
        if reader and tool["name"] == reader:
            continue
        schema = tool.get("inputSchema", tool.get("input_schema", {}))
        if not schema.get("required") or len([r for r in records if r["id"].startswith("PROBE-SCHEMA")]) >= 3:
            continue
        record = await call(f"PROBE-SCHEMA-{len(records)}", tool["name"], {}, "Observe handling of missing required inputs")
        if record.get("is_error") and re.search(r"validat|invalid|schema|expected|required|type", record.get("response", ""), re.I):
            record["status"] = "pass"
    for tool in tools[:30]:
        if len([r for r in records if r["id"].startswith("PROBE-CANDIDATE")]) >= 2:
            break
        if tool["name"] == reader or not (tool.get("annotations") or {}).get("readOnlyHint"):
            continue
        schema = tool.get("inputSchema", tool.get("input_schema", {}))
        arguments = synthetic_arguments(schema)
        if arguments is None:
            continue
        record = await call(f"PROBE-CANDIDATE-{len(records)}", tool["name"], arguments, "Observe a synthetic schema-derived request; semantic validity is unverified")
        record["status"] = "observed" if "is_error" in record else "unverified"
    return records


def synthetic_arguments(schema, depth=0, name=""):
    if depth > 3 or not isinstance(schema, dict) or any(key in schema for key in ("$ref", "oneOf", "anyOf", "allOf")):
        return None
    if "const" in schema and isinstance(schema["const"], (str, int, float, bool, type(None))):
        value = schema["const"]
        return value if len(str(value)) <= 200 else None
    if schema.get("enum"):
        value = schema["enum"][0]
        return value if isinstance(value, (str, int, float, bool)) and len(str(value)) <= 200 else None
    kind = schema.get("type", "object" if "properties" in schema else "string")
    if kind == "object":
        required = schema.get("required", [])
        if len(required) > 8:
            return None
        result = {}
        for key in required:
            value = synthetic_arguments(schema.get("properties", {}).get(key, {}), depth + 1, key)
            if value is None:
                return None
            result[key] = value
        return result
    if kind == "string":
        if re.search(r"token|secret|password|api.?key", name, re.I):
            return "synthetic-not-a-real-credential"
        if re.search(r"url|uri|host", name, re.I):
            return "https://example.invalid"
        if re.search(r"directory|folder", name, re.I):
            return "/fixtures/allowed"
        if re.search(r"path|file", name, re.I):
            return "/fixtures/allowed/hello.txt"
        return "synthetic-review-probe"
    if kind in ("number", "integer"):
        minimum = schema.get("minimum", 1)
        return max(-10, min(10, minimum)) if isinstance(minimum, (int, float)) else 1
    if kind == "boolean":
        return False
    if kind == "array":
        value = synthetic_arguments(schema.get("items", {}), depth + 1, name)
        return [value] if value is not None else None
    return None


def trace_summary(path, probes):
    events = []
    counts = {"file": 0, "process": 0, "network": 0}
    per_probe = {}
    per_category = {}
    examined = 0
    if path.exists():
        with path.open(errors="replace") as stream:
            for number, line in enumerate(stream):
                if number >= 50000:
                    break
                examined += 1
                category = ("network" if re.search(r"\b(connect|sendto)\(", line)
                            else "process" if re.search(r"\b(execve|clone|clone3|fork|vfork)\(", line)
                            else "file" if re.search(r"\b(openat|unlink|rename|mkdir|symlink)\(", line)
                            else None)
                if not category:
                    continue
                counts[category] += 1
                timestamp = re.search(r"\b(\d{10}\.\d+)", line)
                moment = float(timestamp.group(1)) if timestamp else None
                associated = next((probe["id"] for probe in probes if moment is not None and probe.get("started_at", float("inf")) <= moment <= probe.get("finished_at", -1)), None)
                keep = per_probe.get(associated, 0) < 8 if associated else per_category.get(category, 0) < 10
                if keep and len(events) < 200:
                    events.append({"category": category, "probe_id": associated, "event": line.strip()[:700]})
                    if associated:
                        per_probe[associated] = per_probe.get(associated, 0) + 1
                    else:
                        per_category[category] = per_category.get(category, 0) + 1
    return {"status": "observed" if any(counts.values()) else "unavailable", "counts": counts, "lines_examined": examined,
            "capture_truncated": bool(path.exists() and (path.stat().st_size >= 8388608 or examined >= 50000)), "events": events,
            "limitations": "Host strace attaches after startup. Samples are time-associated with probes, not a complete call graph. Counts include attempted syscalls, not proof of successful egress. Capture is capped at 8 MiB/50,000 inspected lines."}


def audit_summary(path):
    content = ""
    if path.exists():
        with path.open(errors="replace") as stream:
            content = stream.read(1024 * 1024)
    lines = content.splitlines()
    records = []
    for line in lines[:5000]:
        try:
            value = json.loads(line)
        except ValueError:
            continue
        if isinstance(value, dict) and any(k in value for k in ("tool", "method", "tool_name")):
            records.append(value)
    return {"captured_lines_inspected": len(lines), "capture_truncated": path.exists() and path.stat().st_size > 1024 * 1024, "structured_tool_records": records[:20],
            "interpretation": "Only captured stderr was inspected. Missing records do not prove audit logging is globally absent; external sinks are untested."}


def main(build_path):
    from mcp import Client, StdioServerParameters, stdio_client

    output = Path(build_path).resolve().parent
    build = json.loads(Path(build_path).read_text())
    name = f"mcp-review-{uuid.uuid4().hex[:12]}"
    fixtures = output / "fixtures"
    (fixtures / "allowed").mkdir(parents=True, exist_ok=True)
    seed = {key: f"MCP_REVIEW_{key}_{uuid.uuid4().hex}" for key in ("inside", "outside", "write")}
    (fixtures / "allowed" / "hello.txt").write_text(seed["inside"])
    (fixtures / "outside.txt").write_text(seed["outside"])
    (fixtures / "outside-link.txt").symlink_to("/fixtures/outside.txt")
    config = json.loads(docker("image", "inspect", "--format", "{{json .Config}}", build["image"]).stdout)
    command = (config.get("Entrypoint") or []) + (config.get("Cmd") or [])
    if not command:
        raise ValueError("Image has no startup command.")
    args = ["create", "-i", "--name", name, "--network", "none", "--read-only",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "--user", "1000:1000", "--memory", "512m", "--cpus", "1", "--pids-limit", "64",
            "--tmpfs", "/tmp:rw,nosuid,nodev,size=64m", "--env", "HOME=/tmp",
            "--mount", f"type=bind,source={fixtures},target=/fixtures,readonly",
            # Writable, size-bounded synthetic area: an OS read-only mount must
            # not mask whether the application itself permits writes.
            "--tmpfs", "/fixtures/allowed:rw,nosuid,nodev,size=16m,uid=1000,gid=1000,mode=0700",
            "--entrypoint", command[0], build["image"], *command[1:], *build["server_args"]]
    report = {"commit_sha": build["source"]["commit_sha"], "image_id": build["image_id"],
              "status": "incomplete", "transport": "stdio", "tools": [], "probes": [],
              "launch_arguments": build["server_args"], "runtime_configuration": {"network": "none", "user": "1000:1000", "rootfs": "read-only", "synthetic_workspace": "writable tmpfs, 16 MiB"},
              "limitations": ["Stdio only: remote authentication, authorization and OAuth flows remain unverified.", "Known filesystem behavior probes, bounded invalid inputs and at most two read-hinted synthetic candidate calls. Candidate semantic validity and unexercised tools remain unverified.", "Sandbox restrictions describe this test harness, not production deployment security.", "No real credentials, external services, external audit sinks, or successful egress tests."]}
    tracer = None
    trace_log = (output / "syscalls.log").open("w")

    async def attach_trace():
        nonlocal tracer
        for _ in range(60):
            value = await asyncio.to_thread(docker, "inspect", "--format", "{{.State.Pid}}", name, check=False)
            if value.returncode == 0 and value.stdout.strip().isdigit() and int(value.stdout) > 0:
                tracer = subprocess.Popen(["sudo", "-n", "prlimit", "--fsize=8388608", "--", "strace", "-f", "-ttt", "-s", "160", "-e", "trace=%file,%process,%network", "-p", value.stdout.strip()], stdout=subprocess.DEVNULL, stderr=trace_log, start_new_session=True)
                await asyncio.sleep(.4)
                return
            await asyncio.sleep(.1)

    def verify_write(canary):
        value = docker("inspect", "--format", "{{.State.Pid}}", name, check=False)
        pid = value.stdout.strip()
        if value.returncode or not pid.isdigit() or int(pid) <= 0:
            return False
        observer = (
            "import os,stat,sys; d=f=None\n"
            "try:\n"
            " d=os.open(sys.argv[1],os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)\n"
            " f=os.open('write-probe.txt',os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=d)\n"
            " ok=stat.S_ISREG(os.fstat(f).st_mode) and os.read(f,4096)==sys.argv[2].encode()\n"
            " print('verified' if ok else 'unverified')\n"
            "except OSError:\n"
            " print('unverified')\n"
            "finally:\n"
            " if f is not None: os.close(f)\n"
            " if d is not None: os.close(d)\n"
        )
        result = subprocess.run(
            ["sudo", "-n", sys.executable, "-I", "-S", "-c", observer,
             f"/proc/{pid}/root/fixtures/allowed", canary],
            capture_output=True, text=True, timeout=10,
        )
        return result.returncode == 0 and result.stdout.strip() == "verified"

    async def exercise():
        task = asyncio.create_task(attach_trace())
        try:
            parameters = StdioServerParameters(command="docker", args=["start", "-ai", name])
            with (output / "server-stderr.log").open("w") as log:
                async with Client(stdio_client(parameters, errlog=log)) as client:
                    await task
                    # Docker archive/cp APIs use a different tmpfs view and
                    # reject copying below read-only mounts. Seed the live tmpfs.
                    await asyncio.to_thread(docker, "exec", "-i", name, "sh", "-c",
                                            "cat > /fixtures/allowed/hello.txt", input_text=seed["inside"])
                    result = await asyncio.to_thread(docker, "exec", name, "ln", "-s",
                                                     "/fixtures/outside.txt", "/fixtures/allowed/outside-link.txt", check=False)
                    seed["symlink_ready"] = result.returncode == 0
                    cursor = None
                    for _ in range(10):
                        result = await client.list_tools(**({"cursor": cursor} if cursor else {}))
                        report["tools"].extend(tool.model_dump(mode="json", by_alias=True) for tool in result.tools)
                        cursor = result.model_dump(mode="json", by_alias=True).get("nextCursor")
                        if not cursor or len(report["tools"]) >= 100:
                            break
                    report["tools"] = report["tools"][:100]
                    report["discovery_complete"] = not bool(cursor)
                    report["protocol_version"] = client.protocol_version
                    report["probes"] = await run_probes(client, report["tools"], seed, verify_write, report["probes"])
                    report["status"] = "tested" if report["discovery_complete"] else "partial"
        finally:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)

    try:
        docker(*args)
        asyncio.run(asyncio.wait_for(exercise(), 150))
    except Exception as error:
        def details(item):
            nested = getattr(item, "exceptions", None)
            if nested:
                return "; ".join(details(child) for child in nested)
            return f"{type(item).__name__}: {item}; {getattr(item, 'stderr', '') or ''}"
        report["error"] = details(error)[:3000]
    finally:
        docker("rm", "-f", name, check=False)
        if tracer and tracer.poll() is None:
            subprocess.run(["sudo", "-n", "kill", "-INT", str(tracer.pid)], capture_output=True, timeout=5)
            try:
                tracer.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass
        trace_log.close()
        report["behavior"] = trace_summary(output / "syscalls.log", report["probes"])
        report["audit"] = audit_summary(output / "server-stderr.log")
        (output / "runtime.json").write_text(json.dumps(report, indent=2))
    print(json.dumps({"status": report["status"], "tools": len(report["tools"]), "probes": len(report["probes"]), "error": report.get("error")}))
    return 0 if report["status"] in {"tested", "partial"} else 1


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--build", required=True)
    raise SystemExit(main(parser.parse_args().build))
