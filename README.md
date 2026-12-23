# Home SOC Lab — Wazuh + Suricata + Kali

A self-built Security Operations Center lab simulating real attacker behavior
and detecting it end-to-end: from network reconnaissance to SSH brute-force,
correlated into a single higher-severity alert using a custom Wazuh rule.

## Architecture

```
┌─────────────────┐       ┌─────────────────┐       ┌─────────────────┐
│  Wazuh Server        │       │  Ubuntu Victim       │       │  Kali Linux          │
│  192.168.56.10       │◄────┤  192.168.56.20       │◄────┤  192.168.56.30       │
│  SIEM + Manager      │       │  Apache, SSH,        │       │  Attacker            │
│  Dashboard           │       │  Suricata IDS,       │       │  Nmap, Hydra,        │
│                      │       │  Wazuh Agent         │       │  Nikto               │
└─────────────────┘       └─────────────────┘       └─────────────────┘
        Isolated host-only lab network (VMware VMnet2, 192.168.56.0/24)
```

- **Hypervisor:** VMware Workstation
- **SIEM:** Wazuh 4.14 (indexer, manager, dashboard — single-host install)
- **IDS:** Suricata 8.0.9 with the Emerging Threats Open ruleset
- **Victim:** Ubuntu Server, Apache2 + OpenSSH, Wazuh agent + Suricata
- **Attacker:** Kali Linux (Nmap, Hydra, Nikto)

## What this lab detects

| Attack simulated | Tool | Detection |
|---|---|---|
| Port/service scanning | `nmap -sS -A` | Suricata ET SCAN signatures → Wazuh rule `100100` |
| SSH brute-force | `hydra` | Wazuh built-in sshd/PAM rules (`5710`, `5712`, `5551`) |
| Web probing | `nikto`, manual traversal/SQLi payloads | Suricata HTTP anomaly rules |
| **Recon → brute-force attack chain** | `nmap` + `hydra` within 5 minutes | **Custom correlation rule `100101`** |

## The custom detection rule

Rather than relying only on Wazuh's default ruleset, I wrote a two-stage
correlation rule that raises a single, higher-severity alert when a
reconnaissance signal (a Suricata port-scan alert) is followed by an SSH
brute-force signal within a 5-minute window — a realistic early-stage
attack pattern, mapped to MITRE ATT&CK T1595 (Active Scanning) and
T1110 (Brute Force).

```xml
<group name="local,">

  <rule id="100100" level="10">
    <if_sid>86601</if_sid>
    <description>Port scan detected (Suricata) - possible recon stage</description>
    <mitre>
      <id>T1595</id>
    </mitre>
    <group>recon_attack_chain,</group>
  </rule>

  <rule id="100101" level="12" frequency="2" timeframe="300">
    <if_matched_sid>100100</if_matched_sid>
    <if_sid>5712</if_sid>
    <description>Recon followed by SSH brute force from the same source IP within 5 minutes</description>
    <mitre>
      <id>T1595</id>
      <id>T1110</id>
    </mitre>
    <group>recon_attack_chain,</group>
  </rule>

</group>
```

## Lessons learned (debugging notes)

Building this surfaced several real issues worth documenting:

1. **Resource sizing matters.** Wazuh's single-host install needs closer to
   8 GB RAM / 4 vCPU than the 4 GB / 2 vCPU I first allocated — the
   dashboard install repeatedly rolled back under-resourced.
2. **Wazuh rule syntax: attributes vs. elements.** `frequency` and
   `timeframe` are attributes of the `<rule>` tag itself, not child
   elements — a common first mistake when writing custom correlation
   rules.
3. **`frequency` must be ≥ 2.** A value of `1` is rejected, since
   "frequency of one" isn't a correlation condition.
4. **Interface stability.** Suricata silently stopped capturing on its
   monitored interface after a VM restart (`failed to poll interface`),
   which meant every attack was invisible until the service was
   restarted — a reminder to always verify the capture interface is
   actually up before trusting "no alerts" as a negative result.
5. **Field-name mismatches break IP correlation.** Suricata's generic
   JSON alerts populate a `src_ip` field, while Wazuh's `<same_source_ip />`
   option expects `srcip`. This silently prevented IP-based correlation
   from ever matching, even when timestamps and source IPs clearly
   lined up — the final rule correlates on timing and rule sequence
   instead, which proved reliable in this topology.

## Screenshots

- `01-agent-active.png` — Wazuh agent registered and active on the victim
- `02-recon-alert.png` — Suricata-detected Nmap scan (rule `100100`)
- `03-bruteforce-alert.png` — SSH brute-force detection (rule `5551`)
- `04-correlation-alert.png` — Custom correlated attack-chain alert (rule `100101`)

## Possible next steps

- Add a Windows victim and enable Sysmon for endpoint telemetry
- Tune Suricata to also populate `srcip` via a custom EVE output mapping
- Add a second correlation rule for web-attack → brute-force sequences
- Export a Wazuh dashboard visualization for the custom rule group