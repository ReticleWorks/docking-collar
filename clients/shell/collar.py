"""Call Docking Collar from a script or a chat bot, without an MCP library.

    export COLLAR_BEARER="$(cat my-collar/keys/reader.token)"
    python3 collar.py                                        # list the tools
    python3 collar.py documents_read '{"path":"welcome.txt"}'  # call one

In a bot, give functions() to your model as its tools. When the model picks one,
run call(name, arguments) and give the text back. Give the bot its own key and a
small policy: everyone who can write to the bot can use what the bot can use.
"""

import json
import os
import sys
import urllib.request

URL = os.environ.get("COLLAR_URL", "http://127.0.0.1:8787/connector/mcp")


def request(method, params):
    message = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
    http = urllib.request.Request(
        URL,
        data=json.dumps(message).encode(),
        headers={
            "Authorization": "Bearer " + os.environ["COLLAR_BEARER"],
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
    )
    with urllib.request.urlopen(http, timeout=65) as reply:
        answer = json.load(reply)
    if "error" in answer:
        raise RuntimeError(answer["error"]["message"])
    return answer["result"]


def functions():
    """The tools that this key may use, as function definitions for a model API."""
    return [
        {
            "type": "function",
            "name": tool["name"],
            "description": tool.get("description", ""),
            "parameters": tool["inputSchema"],
        }
        for tool in request("tools/list", {})["tools"]
    ]


def call(name, arguments):
    """Run one tool. Returns whether it worked, and its text."""
    result = request("tools/call", {"name": name, "arguments": arguments})
    text = "\n".join(part.get("text", "") for part in result["content"])
    return not result.get("isError", False), text


if __name__ == "__main__":
    if len(sys.argv) == 1:
        for tool in functions():
            print(tool["name"], "-", tool["description"])
    else:
        worked, text = call(sys.argv[1], json.loads(sys.argv[2] if len(sys.argv) > 2 else "{}"))
        print(text)
        sys.exit(0 if worked else 1)
