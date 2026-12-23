#!/usr/bin/env python3
"""Check HTTPS, direct bearer authentication, and both generations of MCP discovery."""

import argparse
import getpass
import json
import sys
import urllib.error
import urllib.parse
import urllib.request


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


opener = urllib.request.build_opener(NoRedirect())


def request(url, payload=None, headers=None, expected=200):
    parsed = urllib.parse.urlsplit(url)
    check(parsed.scheme == "https" and bool(parsed.hostname) and not parsed.username,
          "Endpoint must be credential-free HTTPS")
    req = urllib.request.Request(url, data=payload, headers=headers or {})
    try:
        response = opener.open(req, timeout=12)
    except urllib.error.HTTPError as error:
        if error.code == expected:
            return error.headers, {}
        raise RuntimeError(f"Unexpected HTTP {error.code}") from None
    with response:
        check(response.status == expected, f"Expected HTTP {expected} from endpoint")
        return response.headers, json.load(response)


def diagnose(endpoint, token):
    url = urllib.parse.urlsplit(endpoint)
    check(url.scheme == "https" and url.path == "/mcp" and not url.query
          and not url.username and not url.fragment, "Expected public HTTPS /mcp URL")
    probe = b'{"jsonrpc":"2.0","id":1,"method":"events/list","params":{}}'
    wire = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
    headers, _ = request(endpoint, probe, wire, expected=401)
    challenge = headers.get("WWW-Authenticate", "")
    check(challenge.lower().startswith("bearer"), "401 response lacks a Bearer challenge")
    print("HTTPS and anonymous request rejection passed")
    wire["Authorization"] = f"Bearer {token}"
    modern_meta = {"_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
                             "io.modelcontextprotocol/clientCapabilities": {}}}

    def rpc(method, params, modern=False):
        hdr = wire.copy()
        if modern:
            hdr.update({"Mcp-Protocol-Version": "2026-07-28", "Mcp-Method": method})
        payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method,
                              "params": params}).encode()
        _, result = request(endpoint, payload, hdr)
        if "error" in result:
            info = result["error"]
            raise RuntimeError(f"{method} failed with JSON-RPC {info.get('code')}")
        return result["result"]

    legacy = {"protocolVersion": "2025-06-18", "capabilities": {},
              "clientInfo": {"name": "mail-mcp-diagnostic", "version": "1"}}
    check("events" in rpc("initialize", legacy)["capabilities"], "Legacy events capability missing")
    discovery = rpc("server/discover", modern_meta, True)
    check("2026-07-28" in discovery.get("supportedVersions", []), "MCP 2.0 version missing")
    check("events" in discovery["capabilities"], "MCP 2.0 events capability missing")
    for mode in (False, True):
        listed = rpc("events/list", modern_meta if mode else {}, mode)["events"]
        event = next((item for item in listed if item["name"] == "email.received"), {})
        check("webhook" in event.get("delivery", []), "Webhook event missing")
        check(set(event["inputSchema"]["properties"]) == {"account", "folder", "sender", "subject"},
              "Invalid filter schema")
        check(set(event["payloadSchema"]["required"]) ==
              {"message_id", "account_id", "folder", "received_at"}, "Invalid payload schema")
    check(any(tool["name"] == "read_message" for tool in rpc("tools/list", modern_meta, True)["tools"]),
          "Read tool missing")
    print("Authenticated initialize, server/discover, events/list and tools/list passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("endpoint")
    parser.add_argument("--token-file", type=argparse.FileType("r"),
                        help="read the MCP token from a private file")
    args = parser.parse_args()
    try:
        token = args.token_file.read().strip() if args.token_file else getpass.getpass("MCP token: ").strip()
        if not token:
            parser.error("generate an MCP token in Settings")
        diagnose(args.endpoint, token)
    except (RuntimeError, urllib.error.URLError, ValueError, KeyError) as error:
        sys.exit(f"Diagnostic failed: {error}")
