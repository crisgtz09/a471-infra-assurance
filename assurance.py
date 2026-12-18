"""Offline verification of synthetic infrastructure inventories and restore copies."""
import argparse
import hashlib
import ipaddress
import json
from pathlib import Path

def restore_check(manifest, directory):
    root = Path(directory).resolve()
    results = []
    for entry in manifest:
        name = entry["path"]
        candidate = (root / name).resolve()
        if not candidate.is_relative_to(root) or not candidate.is_file():
            results.append({"path": name, "status": "missing-or-invalid"})
            continue
        with candidate.open("rb") as source:
            actual = hashlib.file_digest(source, "sha256").hexdigest()
        results.append({"path": name, "status": "verified" if actual == entry["sha256"].lower() else "mismatch"})
    return results

def allowed(rules, source, destination, port):
    source, destination = ipaddress.ip_address(source), ipaddress.ip_address(destination)
    for rule in rules:
        if (source in ipaddress.ip_network(rule["source"]) and
            destination in ipaddress.ip_network(rule["destination"]) and
            port in rule["ports"]):
            return rule["action"] == "allow"
    return False

def evaluate(inventory):
    hosts = inventory["hosts"]
    vm_list = inventory["vms"]
    names = {host["name"] for host in hosts}
    if len(names) != len(hosts) or any(vm["host"] not in names for vm in vm_list):
        raise ValueError("Invalid host inventory or placement")
    for h in hosts:
        if h["ram_gib"] <= 0 or h["storage_gib"] <= 0:
            raise ValueError("Host capacity must be positive")
    for vm in vm_list:
        if vm["ram_gib"] <= 0 or vm["storage_gib"] <= 0:
            raise ValueError("VM allocation must be positive")
    capacity = []
    for host in hosts:
        assigned = [vm for vm in vm_list if vm["host"] == host["name"]]
        ram = sum(vm["ram_gib"] for vm in assigned)
        disk = sum(vm["storage_gib"] for vm in assigned)
        capacity.append({"host": host["name"], "ram_percent": round(100*ram/host["ram_gib"],1),
                         "storage_percent": round(100*disk/host["storage_gib"],1),
                         "status": "review" if ram > .8*host["ram_gib"] or disk > .8*host["storage_gib"] else "within-baseline"})
    flows = []
    for check in inventory["checks"]:
        actual = allowed(inventory["rules"], check["source"], check["destination"], check["port"])
        flows.append({"name":check["name"], "allowed":actual, "matches_expected":actual == check["expected"]})
    return {"capacity":capacity,"flows":flows}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("inventory",type=Path)
    p.add_argument("--manifest",type=Path)
    p.add_argument("--restore-dir",type=Path)
    a=p.parse_args()
    if bool(a.manifest) != bool(a.restore_dir):
        p.error("--manifest and --restore-dir must be provided together")
    data=evaluate(json.loads(a.inventory.read_text()))
    if a.manifest:
        data["restore"]=restore_check(json.loads(a.manifest.read_text()),a.restore_dir)
    print(json.dumps(data,indent=2))
    return 1 if any(not r["matches_expected"] for r in data["flows"]) or any(r["status"]!="verified" for r in data.get("restore",[])) else 0

if __name__=="__main__":
    raise SystemExit(main())
