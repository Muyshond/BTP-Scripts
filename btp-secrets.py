#!/usr/bin/env python3
"""
BTP secrets & technical accounts inventory
==========================================

Bouwt een inventaris (CSV) van:
  - service instances en service bindings/keys per subaccount (Service Manager, via btp CLI)
  - users per subaccount (om technische users te herkennen)
  - optioneel: Cloud Foundry service keys en app bindings (via cf CLI)
  - optioneel: destinations en destination-certificaten (via Destination Service API)

Er worden NOOIT secretwaarden weggeschreven: alleen namen, types, datums en of er
een secret aanwezig is.

Vereisten
---------
  - Python 3.8+ (geen extra packages nodig)
  - btp CLI, ingelogd:   btp login --sso   (en global account gekozen)
  - optioneel cf CLI, ingelogd per landscape: cf login --sso -a https://api.cf.<regio>.hana.ondemand.com

Gebruik
-------
  py -3 btp_secrets_inventory.py                      # alleen btp CLI
  py -3 btp_secrets_inventory.py --cf                 # + Cloud Foundry (huidige cf login)
  python3 btp_secrets_inventory.py --destinations dest_keys.json
  python3 btp_secrets_inventory.py --subaccount <guid>  # beperken tot een of meer subaccounts
  python3 btp_secrets_inventory.py -o inventaris.csv --no-users

dest_keys.json (voor --destinations) koppelt een subaccount (GUID of subdomain) aan
een service key van de Destination service (lite plan) in dat subaccount:
  {
    "my-subaccount-subdomain": "keys/dest-key-dev.json",
    "1234abcd-....":           "keys/dest-key-prd.json"
  }
De key-bestanden zijn de JSON zoals je die uit de cockpit of 'btp get services/binding' haalt
(velden clientid, clientsecret, url, uri; eventueel genest onder "credentials").
"""

import argparse
import base64
import csv
import json
import subprocess
import sys
import urllib.parse
import urllib.request
from datetime import datetime, timezone

COLUMNS = [
    "bron", "subaccount", "subaccount_id", "regio", "cf_org", "cf_space",
    "type", "naam", "id", "gekoppeld_aan", "service", "plan",
    "bevat_secret", "aangemaakt", "gewijzigd", "leeftijd_dagen", "opmerking",
]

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
        warn(f"Commando niet gevonden: {cmd[0]}")
        return None
    except subprocess.TimeoutExpired:
        warn(f"Timeout: {' '.join(cmd)}")
        return None
    if res.returncode != 0:
        err = (res.stderr or res.stdout).strip().splitlines()
        warn(f"Fout bij '{' '.join(cmd)}': {err[-1] if err else 'onbekend'}")
        return None
    out = res.stdout.strip()
    if not out:
        return []
    try:
        return json.loads(out)
    except json.JSONDecodeError:
        # btp CLI zet soms tekst voor/na de JSON; probeer het JSON-deel eruit te halen
        start = min([i for i in (out.find("["), out.find("{")) if i >= 0], default=-1)
        if start >= 0:
            try:
                return json.loads(out[start:])
            except json.JSONDecodeError:
                pass
        warn(f"Geen geldige JSON van '{' '.join(cmd)}'")
        return None


def as_list(data, *keys):
    """btp CLI geeft soms een lijst, soms een object met de lijst onder een key."""
    if data is None:
        return []
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for k in keys + ("items", "value", "resources", "users"):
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
    if r["aangemaakt"] and r["leeftijd_dagen"] == "":
        r["leeftijd_dagen"] = age_days(r["aangemaakt"])
    return r


# --------------------------------------------------------------------------- btp CLI

def collect_subaccounts(only=None):
    data = btp("get", "accounts/global-account", "--show-hierarchy")
    if data is None:
        sys.exit("Kan global account niet ophalen. Ben je ingelogd met 'btp login'?")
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
        found = [s for s in found if s["guid"] in only or s["subdomain"] in only or s["name"] in only]
    return found


def collect_service_manager(sa):
    rows = []
    sid = sa["guid"]
    base = dict(bron="btp-service-manager", subaccount=sa["name"], subaccount_id=sid, regio=sa["region"])

    offerings = {o.get("id"): o.get("name") for o in as_list(btp("list", "services/offering", "--subaccount", sid))}
    plans = {}
    for p in as_list(btp("list", "services/plan", "--subaccount", sid)):
        plans[p.get("id")] = (p.get("name"), offerings.get(p.get("service_offering_id"), ""))

    instances = {}
    for inst in as_list(btp("list", "services/instance", "--subaccount", sid)):
        plan_name, svc = plans.get(inst.get("service_plan_id"), ("", ""))
        ctx = inst.get("context") or {}
        instances[inst.get("id")] = (inst.get("name"), svc, plan_name)
        rows.append(row(**base,
                        type="service-instance",
                        naam=inst.get("name"),
                        id=inst.get("id"),
                        service=svc or inst.get("service_name", ""),
                        plan=plan_name or inst.get("plan_name", ""),
                        cf_org=ctx.get("organization_name", ""),
                        cf_space=ctx.get("space_name", ""),
                        bevat_secret="nee",
                        aangemaakt=inst.get("created_at"),
                        gewijzigd=inst.get("updated_at"),
                        opmerking=f"platform={inst.get('platform_id', '')}"))

    for b in as_list(btp("list", "services/binding", "--subaccount", sid)):
        inst_name, svc, plan_name = instances.get(b.get("service_instance_id"), ("", "", ""))
        ctx = b.get("context") or {}
        rows.append(row(**base,
                        type="service-binding/key",
                        naam=b.get("name"),
                        id=b.get("id"),
                        gekoppeld_aan=inst_name or b.get("service_instance_id", ""),
                        service=svc,
                        plan=plan_name,
                        cf_org=ctx.get("organization_name", ""),
                        cf_space=ctx.get("space_name", ""),
                        bevat_secret="ja (credentials)",
                        aangemaakt=b.get("created_at"),
                        gewijzigd=b.get("updated_at"),
                        opmerking="ready" if b.get("ready") else "niet ready"))
    return rows


def collect_users(sa=None):
    args = ["list", "security/user"]
    if sa:
        args += ["--subaccount", sa["guid"]]
    rows = []
    for u in as_list(btp(*args)):
        if isinstance(u, str):
            name, origin = u, ""
        else:
            name = u.get("username") or u.get("userName") or u.get("email") or u.get("id", "")
            origin = u.get("origin", "")
        rows.append(row(bron="btp-security",
                        subaccount=sa["name"] if sa else "(global account)",
                        subaccount_id=sa["guid"] if sa else "",
                        regio=sa["region"] if sa else "",
                        type="user", naam=name, bevat_secret="n.v.t.",
                        opmerking=f"origin={origin}" if origin else ""))
    return rows


# --------------------------------------------------------------------------- Cloud Foundry

def cf_get_all(path):
    items, nxt = [], path
    while nxt:
        data = run_json(["cf", "curl", nxt])
        if not isinstance(data, dict):
            break
        if data.get("errors"):
            warn(f"cf curl {nxt}: {data['errors'][0].get('detail')}")
            break
        items += data.get("resources", [])
        href = ((data.get("pagination") or {}).get("next") or {}).get("href")
        if href:
            u = urllib.parse.urlparse(href)
            nxt = u.path + ("?" + u.query if u.query else "")
        else:
            nxt = None
    return items


def collect_cf():
    print("Cloud Foundry (huidige cf login) ...")
    orgs = {o["guid"]: o["name"] for o in cf_get_all("/v3/organizations?per_page=5000")}
    spaces = {}
    for s in cf_get_all("/v3/spaces?per_page=5000"):
        org_guid = s["relationships"]["organization"]["data"]["guid"]
        spaces[s["guid"]] = (s["name"], orgs.get(org_guid, org_guid))
    instances = {}
    for i in cf_get_all("/v3/service_instances?per_page=5000"):
        sp = i["relationships"]["space"]["data"]["guid"]
        instances[i["guid"]] = (i["name"], sp, i.get("type", ""))
    apps = {a["guid"]: a["name"] for a in cf_get_all("/v3/apps?per_page=5000")}

    rows = []
    for b in cf_get_all("/v3/service_credential_bindings?per_page=5000"):
        rel = b.get("relationships", {})
        inst_guid = ((rel.get("service_instance") or {}).get("data") or {}).get("guid")
        app_guid = ((rel.get("app") or {}).get("data") or {}).get("guid")
        inst_name, space_guid, inst_type = instances.get(inst_guid, (inst_guid, "", ""))
        space_name, org_name = spaces.get(space_guid, ("", ""))
        is_key = b.get("type") == "key"
        rows.append(row(bron="cf",
                        cf_org=org_name, cf_space=space_name,
                        type="cf-service-key" if is_key else "cf-app-binding",
                        naam=b.get("name") or (apps.get(app_guid, app_guid) if app_guid else ""),
                        id=b.get("guid"),
                        gekoppeld_aan=inst_name,
                        bevat_secret="ja (credentials)",
                        aangemaakt=b.get("created_at"),
                        gewijzigd=b.get("updated_at"),
                        opmerking=" ".join(filter(None, [
                            "" if is_key else f"app={apps.get(app_guid, app_guid)}",
                            f"instance_type={inst_type}" if inst_type else "",
                        ]))))
    return rows


# --------------------------------------------------------------------------- Destinations

SECRET_FIELDS = ("Password", "clientSecret", "tokenServicePassword", "KeyStorePassword",
                 "TrustStorePassword", "SystemUserPassword")


def http_json(url, headers=None, data=None):
    req = urllib.request.Request(url, headers=headers or {}, data=data)
    with urllib.request.urlopen(req, timeout=60) as resp:
        return json.loads(resp.read().decode())


def collect_destinations(sa, key_file):
    rows = []
    try:
        with open(key_file) as f:
            key = json.load(f)
        key = key.get("credentials", key)
        basic = base64.b64encode(f"{key['clientid']}:{key['clientsecret']}".encode()).decode()
        tok = http_json(key["url"].rstrip("/") + "/oauth/token",
                        headers={"Authorization": f"Basic {basic}",
                                 "Content-Type": "application/x-www-form-urlencoded"},
                        data=b"grant_type=client_credentials")["access_token"]
    except Exception as e:  # noqa: BLE001
        warn(f"Destination-token voor {sa['name']} mislukt: {e}")
        return rows

    hdr = {"Authorization": f"Bearer {tok}"}
    api = key["uri"].rstrip("/") + "/destination-configuration/v1"
    base = dict(bron="destination-service", subaccount=sa["name"], subaccount_id=sa["guid"], regio=sa["region"])

    for level, path in (("subaccount", "subaccountDestinations"), ("instance", "instanceDestinations")):
        try:
            dests = http_json(f"{api}/{path}", headers=hdr)
        except Exception as e:  # noqa: BLE001
            warn(f"{path} voor {sa['name']}: {e}")
            continue
        for d in dests:
            secrets = [k for k in SECRET_FIELDS if d.get(k)]
            rows.append(row(**base,
                            type=f"destination ({level})",
                            naam=d.get("Name"),
                            gekoppeld_aan=d.get("URL", ""),
                            service=d.get("Type", ""),
                            plan=d.get("Authentication", ""),
                            bevat_secret=("ja: " + ", ".join(secrets)) if secrets else "nee",
                            opmerking=" ".join(filter(None, [
                                f"user={d['User']}" if d.get("User") else "",
                                f"clientId={d['clientId']}" if d.get("clientId") else "",
                                f"keystore={d['KeyStoreLocation']}" if d.get("KeyStoreLocation") else "",
                                f"proxy={d.get('ProxyType', '')}",
                            ]))))

    for level, path in (("subaccount", "subaccountCertificates"), ("instance", "instanceCertificates")):
        try:
            certs = http_json(f"{api}/{path}", headers=hdr)
        except Exception as e:  # noqa: BLE001
            warn(f"{path} voor {sa['name']}: {e}")
            continue
        for c in certs:
            rows.append(row(**base, type=f"destination-certificaat ({level})",
                            naam=c.get("Name"), service=c.get("Type", ""),
                            bevat_secret="ja (keystore/certificaat)"))
    return rows


# --------------------------------------------------------------------------- main

def main():
    ap = argparse.ArgumentParser(description="Inventaris van secrets en technische accounts op SAP BTP")
    ap.add_argument("-o", "--output", default=f"btp_inventaris_{datetime.now():%Y%m%d_%H%M}.csv")
    ap.add_argument("--subaccount", action="append", help="GUID, subdomain of naam (herhaalbaar)")
    ap.add_argument("--cf", action="store_true", help="ook Cloud Foundry ophalen (huidige cf login)")
    ap.add_argument("--destinations", metavar="JSON", help="mapping subaccount -> destination service key")
    ap.add_argument("--no-users", action="store_true", help="users niet ophalen")
    args = ap.parse_args()

    dest_map = {}
    if args.destinations:
        with open(args.destinations) as f:
            dest_map = json.load(f)

    rows = []
    print("Global account ophalen ...")
    subaccounts = collect_subaccounts(args.subaccount)
    print(f"{len(subaccounts)} subaccount(s) gevonden.")

    if not args.no_users:
        rows += collect_users(None)

    for i, sa in enumerate(subaccounts, 1):
        print(f"[{i}/{len(subaccounts)}] {sa['path']} / {sa['name']} ({sa['region']})")
        rows += collect_service_manager(sa)
        if not args.no_users:
            rows += collect_users(sa)
        key_file = dest_map.get(sa["guid"]) or dest_map.get(sa["subdomain"]) or dest_map.get(sa["name"])
        if key_file:
            rows += collect_destinations(sa, key_file)

    if args.cf:
        rows += collect_cf()

    with open(args.output, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.DictWriter(f, fieldnames=COLUMNS, delimiter=";")
        w.writeheader()
        w.writerows(rows)

    counts = {}
    for r in rows:
        counts[r["type"]] = counts.get(r["type"], 0) + 1
    print(f"\nKlaar: {len(rows)} regels -> {args.output}")
    for t, n in sorted(counts.items()):
        print(f"  {t:35} {n}")
    old = [r for r in rows if isinstance(r["leeftijd_dagen"], int) and r["leeftijd_dagen"] > 365
           and r["bevat_secret"].startswith("ja")]
    if old:
        print(f"\n{len(old)} credentials ouder dan 1 jaar (kandidaten voor rotatie/opruimen).")
    if WARNINGS:
        print(f"\n{len(WARNINGS)} waarschuwing(en), zie hierboven (vaak: geen rechten op een subaccount).")


if __name__ == "__main__":
    main()