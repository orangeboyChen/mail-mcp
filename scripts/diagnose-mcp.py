#!/usr/bin/env python3
"""Check HTTPS, OAuth metadata, tools and both generations of MCP discovery."""

import argparse
import json
import os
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
    check("resource_metadata=" in challenge, "401 response lacks OAuth resource discovery")
    origin = f"{url.scheme}://{url.netloc}"
    _, resource = request(f"{origin}/.well-known/oauth-protected-resource{url.path}")
    check(resource.get("resource") == endpoint, "Protected resource does not match the MCP URL")
    issuer = urllib.parse.urlsplit(resource["authorization_servers"][0])
    metadata_url = (f"{issuer.scheme}://{issuer.netloc}/.well-known/oauth-authorization-server"
                    f"{issuer.path}")
    _, authorization = request(metadata_url)
    check(authorization.get("issuer") == issuer.geturl(), "Authorization metadata issuer mismatch")
    check("S256" in authorization.get("code_challenge_methods_supported", []), "PKCE S256 missing")
    check(authorization.get("client_id_metadata_document_supported") is True,
          "CIMD support missing")
    check(bool(authorization.get("registration_endpoint")), "DCR fallback missing")
    check(bool(authorization.get("revocation_endpoint")), "Revocation endpoint missing")
    check("refresh_token" in authorization.get("grant_types_supported", []), "Refresh support missing")
    print("HTTPS, protected resource metadata, CIMD, DCR, PKCE, refresh and revocation passed")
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
    args = parser.parse_args()
    token = os.environ.get("MCP_DIAGNOSTIC_TOKEN")
    if not token:
        parser.error("set MCP_DIAGNOSTIC_TOKEN to an existing authorized OAuth access token")
    try:
        diagnose(args.endpoint, token)
    except (RuntimeError, urllib.error.URLError, ValueError, KeyError) as error:
        sys.exit(f"Diagnostic failed: {error}")
