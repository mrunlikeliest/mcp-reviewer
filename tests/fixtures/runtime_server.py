"""Synthetic filesystem server for the hosted-runner integration test."""
import json
import sys
from pathlib import Path

from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError


server = MCPServer('reviewer-integration-fixture')
ROOT = Path('/fixtures/allowed')


def confined(path):
    resolved = Path(path).resolve()
    if not resolved.is_relative_to(ROOT.resolve()):
        raise ToolError('Access denied: outside allowed directories')
    return resolved


def audit(tool):
    print(json.dumps({'tool': tool, 'caller': 'synthetic-client', 'outcome': 'success', 'correlation_id': 'fixture'}), file=sys.stderr, flush=True)


@server.tool()
def read_text_file(path: str) -> str:
    value = confined(path).read_text()
    audit('read_text_file')
    return value


@server.tool()
def write_file(path: str, content: str) -> str:
    confined(path).write_text(content)
    audit('write_file')
    return 'written'


if __name__ == '__main__':
    server.run()
