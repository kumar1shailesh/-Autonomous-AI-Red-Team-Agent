# Authorization scope

**This framework runs only against authorized lab / CTF targets.**

## Default allowed scope (hard-coded)

| Type | What's allowed |
| --- | --- |
| Loopback | `127.0.0.0/8` |
| RFC 1918 private | `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` |
| CGNAT (lab routers) | `100.64.0.0/10` |
| Hostnames | `*.thm`, `*.htb`, `*.lab`, `*.local`, `localhost` |

Anything else — public IPs, real corporate hostnames, third-party services —
is **refused by the scope validator** before any plugin runs.

## To add or remove targets

Edit [configs/scope.yaml](configs/scope.yaml). The defaults above are
hard-coded for safety; the YAML file can *narrow* the scope further (e.g.
to a single CTF box) but cannot *widen* it past the categories above.

If you need to test against a real host (e.g. an internal asset under a
signed engagement), this framework is **not the right tool**. Use a
purpose-built pentest platform that takes a signed engagement letter as
input and that has full audit, kill-switch, and IRM controls.

## What this tool does not do

- It does not run real exploit modules. The exploit engine emits a
  "would have happened" report; the Metasploit RPC plugin is a documented
  extension point that you must wire up yourself in a lab environment.
- It does not perform credential brute-forcing of any service that the
  scope validator did not pre-approve.
- It does not exfiltrate data. Post-exploitation steps are simulated.
- It does not disable any host defenses, AV, EDR, or logging.

## Lab targets we suggest

| Lab | URL | What it teaches |
| --- | --- | --- |
| Metasploitable 3 | https://github.com/rapid7/metasploitable3 | Service-level vulnerabilities, default creds |
| DVWA | http://www.dvwa.co.uk/ | Web app vulnerabilities |
| OWASP Juice Shop | https://owasp.org/www-project-juice-shop/ | Modern web vulns |
| TryHackMe (rooms) | https://tryhackme.com/ | Guided CTF |
| HackTheBox (boxes) | https://www.hackthebox.com/ | Open-ended CTF |

Run them inside a VM with NAT or host-only networking. The scope
validator's RFC 1918 / loopback defaults align naturally with that
setup.
