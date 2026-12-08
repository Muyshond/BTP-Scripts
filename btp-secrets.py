#!/usr/bin/env python3
"""
Builds CSV
No secrets are stored, only client IDs

Usage: py -3 btp-secrets.py

"""

import argparse
import base64
import csv
import json
import re
import shutil
import subprocess
import sys
import urllib.parse
import urllib.request
from collections import Counter
from datetime import datetime, timezone

COLUMNS = [
    "subaccount", "cf_org", "cf_space",
    "type", "name", "id", "client_id_or_user", "credential_type", "linked_to", "service", "plan",
    "secret", "created",
]

TECH_USER_PATTERN = r"^(tu|tech|svc|srv|sys|api|int|cpi|rfc|batch|job)[-_.]|^sb-|!b\d+$"

WARNINGS = []


def warn(msg):
    WARNINGS.append(msg)
    print(f"  ! {msg}", file=sys.stderr)


# --------------------------------------------------------------------------- helpers

def run_json(cmd):
    """Run a CLI command and parse JSON output. Returns None on failure."""
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    except FileNotFoundError:
        return None
    except subprocess.TimeoutExpired:
        return None
    if res.returncode != 0:
        err = (res.stderr or res.stdout).strip().splitlines()
        return None
    out = res.stdout.strip()
    if not out:
        return []
    try:
        return json.loads(out)
    except json.JSONDecodeError:
        # btp CLI sometimes prints text around the JSON; try to extract the JSON part
        start = min([i for i in (out.find("["), out.find("{")) if i >= 0], default=-1)
        if start >= 0:
            try:
                return json.loads(out[start:])
            except json.JSONDecodeError:
                pass
        warn(f"Not a valid json '{' '.join(cmd)}'")
        return None


def as_list(data):
    """btp CLI returns either a list or an object with the list under a key."""
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for k in ("items", "value", "resources", "users"):
            if isinstance(data.get(k), list):
                return data[k]
    return []


def btp(*args):
    return run_json(["btp", "--format", "json", *args])


def parse_date(value):
    if not value:
        return None
    if isinstance(value, (int, float)):  # epoch ms
        try:
            return datetime.fromtimestamp(value / 1000, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    s = str(value).strip().replace("Z", "+00:00")
    for fmt in (None, "%b %d, %Y, %I:%M:%S %p", "%Y-%m-%d %H:%M:%S"):
        try:
            d = datetime.fromisoformat(s) if fmt is None else datetime.strptime(s, fmt)
            return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def age_days(created):
    d = parse_date(created)
    return (datetime.now(timezone.utc) - d).days if d else ""


def row(**kw):
    r = {c: "" for c in COLUMNS}
    r.update({k: ("" if v is None else v) for k, v in kw.items()})
    return r


# --------------------------------------------------------------------------- btp CLI

def collect_subaccounts(only=None):
    data = btp("get", "accounts/global-account", "--show-hierarchy")
    if data is None:
        print("Not logged in to btp, starting 'btp login --sso' ...")
        subprocess.run(["btp", "login", "--sso"])  # interactive: do not capture
        data = btp("get", "accounts/global-account", "--show-hierarchy")
        if data is None:
            sys.exit("Could not read the global account. Run 'btp login --sso' and try again.")

    found = []

    def walk(node, path):
        for sa in node.get("subaccounts", []) or []:
            found.append({
                "guid": sa.get("guid"),
                "name": sa.get("displayName"),
                "subdomain": sa.get("subdomain"),
                "region": sa.get("region"),
                "path": path,
            })
        for child in node.get("children", []) or []:
            walk(child, f"{path}/{child.get('displayName', '')}")

    walk(data, data.get("displayName", "GA"))
    if only:
        only = set(only)
        found = [s for s in found if only & {s["guid"], s["subdomain"], s["name"]}]
    return found


ID_FIELDS = ("clientid", "user", "username", "hdi_user", "apikey_id")
NOT_SECRET = {"verificationkey", "certificate"}


def credential_info(creds):
    """Extract only identifying fields and the NAMES of secret fields from a
    credentials object. Secret values themselves are never returned."""
    ids, secret_fields, ctype = [], [], ""
    stack = [("", creds)]
    while stack:
        prefix, obj = stack.pop()
        for k, v in obj.items():
            path, kl = prefix + k, k.lower()
            if isinstance(v, dict):
                stack.append((path + ".", v))
            elif kl == "credential-type":
                ctype = ctype or str(v)
            elif kl in ID_FIELDS and isinstance(v, str) and v not in ids:
                ids.append(v)
            elif kl not in NOT_SECRET and v and (
                    kl == "key" or any(h in kl for h in ("secret", "password", "private", "apikey", "token"))):
                secret_fields.append(path)
    return ids, ctype, secret_labels(secret_fields)


def secret_labels(fields):
    """Field names (e.g. 'uaa.clientsecret', 'KeyStorePassword') -> simple labels."""
    labels = []
    for f in fields:
        f = f.lower().rsplit(".", 1)[-1]
        label = ("password" if "password" in f else "clientsecret" if "secret" in f
                 else "apikey" if "apikey" in f else "token" if "token" in f else "private key")
        if label not in labels:
            labels.append(label)
    return ", ".join(labels)


def unauth(subaccount, what):
    """Row that marks something we could not read (usually: no authorization)."""
    warn(f"Unauthorized: {what} in {subaccount}")
    return row(subaccount=subaccount, type="unauthorized", linked_to=what)


def collect_service_manager(sa):
    rows = []

    def sm_list(kind):
        data = btp("list", f"services/{kind}", "--subaccount", sa["guid"])
        if data is None:
            rows.append(unauth(sa["name"], f"service {kind}s"))
        return as_list(data)

    offerings = {o.get("id"): o.get("name") for o in sm_list("offering")}
    plans = {p.get("id"): (p.get("name"), offerings.get(p.get("service_offering_id"), ""))
             for p in sm_list("plan")}
    instances = {}
    for inst in sm_list("instance"):
        plan_name, svc = plans.get(inst.get("service_plan_id"), ("", ""))
        instances[inst.get("id")] = (inst.get("name"), svc or inst.get("service_name", ""),
                                     plan_name or inst.get("plan_name", ""))

    dest_key = None
    for b in sm_list("binding"):
        inst_name, svc, plan_name = instances.get(b.get("service_instance_id"), ("", "", ""))
        ctx = b.get("context") or {}
        detail = btp("get", "services/binding", "--id", b.get("id"), "--subaccount", sa["guid"])
        creds = (detail or {}).get("credentials") if isinstance(detail, dict) else None
        if (dest_key is None and svc == "destination" and isinstance(creds, dict)
                and all(creds.get(k) for k in ("clientid", "clientsecret", "url", "uri"))):
            dest_key = creds  # in memory only, used to fetch destinations
        ids, ctype, secret = credential_info(creds) if isinstance(creds, dict) else ([], "", "unknown")
        rows.append(row(subaccount=sa["name"],
                        type="service-binding/key",
                        name=b.get("name"),
                        id=b.get("id"),
                        client_id_or_user=", ".join(ids),
                        credential_type=ctype,
                        linked_to=inst_name or b.get("service_instance_id", ""),
                        service=svc,
                        plan=plan_name,
                        cf_org=ctx.get("organization_name", ""),
                        cf_space=ctx.get("space_name", ""),
                        secret=secret,
                        created=b.get("created_at")))
    return rows, dest_key


def is_technical(name, pattern):
    return "@" not in name or bool(re.search(pattern, name, re.IGNORECASE))


def idp_origins(sa):
    """sap.default + all IdPs (trust configurations) of the subaccount, like btp-user-access.ps1."""
    origins = ["sap.default"]
    if sa:
        for t in as_list(btp("list", "security/trust", "--subaccount", sa["guid"])):
            o = isinstance(t, dict) and (t.get("originKey") or t.get("origin"))
            if o and o not in origins:
                origins.append(o)
    return origins


def collect_users(sa, pattern, all_users=False):
    scope = ["--subaccount", sa["guid"]] if sa else []
    rows = []
    for origin in idp_origins(sa):
        users = btp("list", "security/user", *scope, "--of-idp", origin)
        if users is None:
            rows.append(unauth(sa["name"] if sa else "(global account)", f"users of IdP: {origin}"))
            continue
        users = as_list(users)
        n_tech = 0
        for u in users:
            if isinstance(u, str):
                name = u
            else:
                name = u.get("username") or u.get("userName") or u.get("email") or u.get("id", "")
            technical = is_technical(name, pattern)
            n_tech += technical
            if not (technical or all_users):
                continue
            rows.append(row(subaccount=sa["name"] if sa else "(global account)",
                            type="technical user" if technical else "user",
                            name=name, client_id_or_user=name, linked_to=f"IdP: {origin}"))
        print(f"    IdP '{origin}': {len(users)} users, {n_tech} technical")
    return rows


# --------------------------------------------------------------------------- Cloud Foundry

CF = shutil.which("cf8") or shutil.which("cf")


def cf_get_all(path):
    items, nxt = [], path
    while nxt:
        data = run_json([CF, "curl", nxt])
        if not isinstance(data, dict):
            break
        if data.get("errors"):
            warn(f"cf curl {nxt}: {data['errors'][0].get('detail')}")
            break
        items += data.get("resources", [])
        href = ((data.get("pagination") or {}).get("next") or {}).get("href")
        nxt = urllib.parse.urlparse(href)._replace(scheme="", netloc="").geturl() if href else None
    return items


def collect_cf():
    print("Cloud Foundry (current cf login) ...")
    if not CF:
        warn("cf CLI not found; skipping Cloud Foundry.")
        return []
    if subprocess.run([CF, "oauth-token"], capture_output=True).returncode != 0:  # also fails on an expired token
        warn("Not logged in to cf ('cf login --sso -a ...'); skipping Cloud Foundry.")
        return []
    orgs = {o["guid"]: o["name"] for o in cf_get_all("/v3/organizations?per_page=5000")}
    spaces = {}
    for s in cf_get_all("/v3/spaces?per_page=5000"):
        org_guid = s["relationships"]["organization"]["data"]["guid"]
        spaces[s["guid"]] = (s["name"], orgs.get(org_guid, org_guid))
    instances = {}
    for i in cf_get_all("/v3/service_instances?per_page=5000"):
        sp = i["relationships"]["space"]["data"]["guid"]
        instances[i["guid"]] = (i["name"], sp)
    apps = {a["guid"]: a["name"] for a in cf_get_all("/v3/apps?per_page=5000")}

    rows = []
    for b in cf_get_all("/v3/service_credential_bindings?per_page=5000"):
        rel = b.get("relationships", {})
        inst_guid = ((rel.get("service_instance") or {}).get("data") or {}).get("guid")
        app_guid = ((rel.get("app") or {}).get("data") or {}).get("guid")
        inst_name, space_guid = instances.get(inst_guid, (inst_guid, ""))
        space_name, org_name = spaces.get(space_guid, ("", ""))
        is_key = b.get("type") == "key"
        rows.append(row(cf_org=org_name, cf_space=space_name,
                        type="cf-service-key" if is_key else "cf-app-binding",
                        name=b.get("name") or (apps.get(app_guid, app_guid) if app_guid else ""),
                        id=b.get("guid"),
                        linked_to=inst_name,
                        secret="credentials",
                        created=b.get("created_at")))
    return rows


# --------------------------------------------------------------------------- Destinations

SECRET_FIELDS = ("Password", "clientSecret", "tokenServicePassword", "KeyStorePassword",
                 "TrustStorePassword", "SystemUserPassword")


def http_json(url, headers=None, data=None):
    req = urllib.request.Request(url, headers=headers or {}, data=data)
    with urllib.request.urlopen(req, timeout=60) as resp:
        return json.loads(resp.read().decode())


def collect_destinations(sa, key):
    """key: credentials dict of a Destination service key, or path to such a JSON file."""
    rows = []
    try:
        if isinstance(key, str):
            with open(key) as f:
                key = json.load(f)
        key = key.get("credentials", key)
        basic = base64.b64encode(f"{key['clientid']}:{key['clientsecret']}".encode()).decode()
        tok = http_json(key["url"].rstrip("/") + "/oauth/token",
                        headers={"Authorization": f"Basic {basic}",
                                 "Content-Type": "application/x-www-form-urlencoded"},
                        data=b"grant_type=client_credentials")["access_token"]
    except Exception as e:  # noqa: BLE001
        warn(f"Destination token for {sa['name']} failed: {e}")
        return [unauth(sa["name"], "destinations")]

    hdr = {"Authorization": f"Bearer {tok}"}
    api = key["uri"].rstrip("/") + "/destination-configuration/v1"
    base = dict(subaccount=sa["name"])

    def fetch(path):
        try:
            return http_json(f"{api}/{path}", headers=hdr)
        except Exception as e:  # noqa: BLE001
            warn(f"{path} for {sa['name']}: {e}")
            rows.append(unauth(sa["name"], path))
            return []

    for level in ("subaccount", "instance"):
        for d in fetch(f"{level}Destinations"):
            rows.append(row(**base,
                            type=f"destination ({level})",
                            name=d.get("Name"),
                            client_id_or_user=d.get("clientId") or d.get("User") or "",
                            linked_to=d.get("URL", ""),
                            service=d.get("Type", ""),
                            plan=d.get("Authentication", ""),
                            secret=secret_labels(k for k in SECRET_FIELDS if d.get(k))))

        for c in fetch(f"{level}Certificates"):
            rows.append(row(**base, type=f"destination-certificate ({level})",
                            name=c.get("Name"), service=c.get("Type", ""),
                            secret="certificate"))
    return rows


# --------------------------------------------------------------------------- main

def main():
    ap = argparse.ArgumentParser(description="Collect secrets and technical users on SAP BTP")
    ap.add_argument("-o", "--output", default=f"btp_inventory_{datetime.now():%Y%m%d_%H%M}.csv")
    ap.add_argument("--subaccount", action="append", help="GUID, subdomain or name (repeatable)")
    ap.add_argument("--no-cf", action="store_true", help="skip Cloud Foundry")
    ap.add_argument("--destinations", metavar="JSON",
                    help="optional: mapping subaccount -> destination service key file, for subaccounts "
                         "where the script finds no Destination service key itself")
    ap.add_argument("--no-users", action="store_true", help="skip users")
    ap.add_argument("--all-users", action="store_true", help="also include personal users (type 'user')")
    ap.add_argument("--tech-pattern", default=TECH_USER_PATTERN,
                    help="regex that marks a user as technical (besides: no '@' in the name)")
    args = ap.parse_args()

    dest_map = {}
    if args.destinations:
        with open(args.destinations) as f:
            dest_map = json.load(f)

    rows = []
    print("Start")
    subaccounts = collect_subaccounts(args.subaccount)
    print(f"{len(subaccounts)} subaccount(s) found.")
    for sa in subaccounts: 
        print(sa.get("name"))

    if not args.no_users:
        rows += collect_users(None, args.tech_pattern, args.all_users)

    for i, sa in enumerate(subaccounts, 1):
        print(f"[{i}/{len(subaccounts)}] {sa['path']} / {sa['name']} ({sa['region']})")
        sm_rows, dest_key = collect_service_manager(sa)
        rows += sm_rows
        if not args.no_users:
            rows += collect_users(sa, args.tech_pattern, args.all_users)
        dest_key = dest_map.get(sa["guid"]) or dest_map.get(sa["subdomain"]) or dest_map.get(sa["name"]) or dest_key
        if dest_key:
            rows += collect_destinations(sa, dest_key)
        else:
            print("    (no Destination service key found: skipping destinations)")

    if not args.no_cf:
        rows += collect_cf()

    with open(args.output, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.DictWriter(f, fieldnames=COLUMNS, delimiter=";")
        w.writeheader()
        w.writerows(rows)

    print(f"\nDone: {len(rows)} rows -> {args.output}")
    for t, n in sorted(Counter(r["type"] for r in rows).items()):
        print(f"  {t:35} {n}")
    old = [r for r in rows if isinstance(age_days(r["created"]), int) and age_days(r["created"]) > 365
           and r["secret"] not in ("", "unknown")]
    if old:
        print(f"\n{len(old)} credentials older than 1 year (candidates for rotation/cleanup).")
    if WARNINGS:
        print(f"\n{len(WARNINGS)} warning(s), see above (often: no authorization on a subaccount).")


if __name__ == "__main__":
    main()