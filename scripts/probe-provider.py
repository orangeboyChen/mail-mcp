#!/usr/bin/env python3
"""Probe one explicitly authorized mail account without sending mail."""

import argparse
import base64
import getpass
import imaplib
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def probe_imap(args, secret):
    with imaplib.IMAP4_SSL(args.host, args.port, ssl_context=ssl.create_default_context(),
                          timeout=15) as conn:
        conn.login(args.username, secret)
        _, advertised = conn.capability()
        caps = advertised[0].decode("ascii", errors="replace").split()
        print("Authenticated IMAP capabilities:", " ".join(caps))
        if args.observe:
            if "IDLE" not in caps and "IMAP4REV2" not in caps:
                sys.exit("Server did not advertise IDLE")
            if not hasattr(conn, "idle"):
                sys.exit("IDLE observation requires Python 3.14 or later")
            conn.select(args.folder, readonly=True)
            print("Observing actual arrival notifications during the requested window")
            exists = 0
            with conn.idle(duration=args.observe) as notifications:
                for kind, _ in notifications:
                    if kind == "EXISTS":
                        exists += 1
            print("Observed EXISTS notifications:", exists)


def probe_eas(args, secret):
    parsed = urllib.parse.urlsplit(args.endpoint)
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username
            or parsed.fragment or parsed.query):
        sys.exit("Use the independently verified HTTPS service endpoint")
    auth = base64.b64encode(f"{args.username}:{secret}".encode()).decode()
    req = urllib.request.Request(args.endpoint, method="OPTIONS",
                                 headers={"Authorization": f"Basic {auth}"})
    with urllib.request.build_opener(NoRedirect()).open(req, timeout=15) as response:
        print("HTTP status:", response.status)
        print("Advertised versions:", response.headers.get("MS-ASProtocolVersions", "missing"))
        print("Advertised commands:", response.headers.get("MS-ASProtocolCommands", "missing"))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    imap = modes.add_parser("imap")
    imap.add_argument("username")
    imap.add_argument("--host", default="imap.qq.com")
    imap.add_argument("--port", type=int, default=993)
    imap.add_argument("--folder", default="INBOX")
    imap.add_argument("--observe", type=int, choices=range(1, 601), metavar="1-600")
    eas = modes.add_parser("eas")
    eas.add_argument("username")
    eas.add_argument("endpoint")
    args = parser.parse_args()
    secret = getpass.getpass("Authorized application credential: ")
    try:
        (probe_imap if args.mode == "imap" else probe_eas)(args, secret)
    except urllib.error.HTTPError as error:
        sys.exit(f"Capability probe returned HTTP {error.code}")
    except (imaplib.IMAP4.error, OSError, ValueError):
        sys.exit("Capability probe failed during authentication or transport")
