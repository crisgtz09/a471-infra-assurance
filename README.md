# A471 Infrastructure Assurance

Reproducible, offline infrastructure validation lab for virtualization capacity, network segmentation and restore integrity. Uses synthetic inventory and documentation-range IPs only.

## Run

Python 3.11+; no dependencies.

```bash
python assurance.py examples/inventory.json --manifest examples/manifest.json --restore-dir examples/restore
python -m unittest discover -s tests -v
```

## Evidence matrix

| Portfolio case | Practical validation |
|---|---|
| Backup and recovery | SHA-256 comparison of restored files against a trusted manifest |
| Network segmentation | First-match TCP policy simulation, explicit expected flows, default deny |
| Virtualization | Host RAM/storage allocation against an 80% review threshold |
| Automation | Deterministic JSON output and exit code for failed flow/restore checks |

The tool only models static IPv4/IPv6 addresses, ports, and declared host allocations. It does not validate actual firewall behavior, vSAN redundancy, live capacity, Veeam jobs or S3 object-lock enforcement. File hashes prove consistency against a trusted manifest, not successful application recovery. The sample is a lab model, not production evidence or a replacement for an actual recovery drill.

Related portfolio: https://crisgtz09.github.io/#proyectos
