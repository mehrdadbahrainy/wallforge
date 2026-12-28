
"""Regenerate the deterministic P2B UI fixtures from the exact reviewed backend.
Run from the repository root. No firewall, host access or mutation; only
pure backend contract functions plus fake readbacks of already-observed links.
The source is immutable; this is not native forwarding qualification.
"""
import hashlib
import json
import pathlib
import subprocess
import sys
import types

REF = "b70c174828d26d69be3753064387ea93bded2051"
source = subprocess.check_output(["git", "show", REF + ":ops/agent/wallforge-agent.py"])
for mod in ("fcntl", "grp", "pwd"):
    if mod not in sys.modules:
        try:
            __import__(mod)
        except ImportError:
            sys.modules[mod] = types.ModuleType(mod)
ns = {"__file__": "wallforge-agent.py", "__name__": "fixture_contract"}
exec(compile(source, "wallforge-agent.py", "exec"), ns)
version = ns["QUALIFIED_UFW_VERSION"]
links = {"wf-in": 7, "wf-out": 11, "wf-alt": 15, "eth0": 2}
eligible = {4: {"wf-in": 7, "wf-out": 11, "wf-alt": 15}, 6: {"wf-in": 7, "wf-alt": 15}}
policy = {"digest": hashlib.sha256(b"fixture exact observed stock reload policy").hexdigest(),
          "configuredDefaultPolicy": "drop", "ipv6": True}
caps = ns["rule_capabilities"]
qualified = caps(version, links, {4: True, 6: True}, policy, eligible, True)
only6 = caps(version, links, {4: False, 6: True}, policy, {6: eligible[6]}, True)
disabled = caps(version, links, {4: False, 6: False}, policy, {}, False)
unqualified = caps(version, links, {4: True, 6: True}, policy, eligible, False)
one = caps(version, links, {4: True, 6: True}, policy, {4: {"wf-in":7}, 6: {}}, True)
old = caps("0.36.2-other", links, {4: True, 6: True}, None, eligible, False)
protected = {22, 5443}
def rule(f=4, ingress="wf-in", egress="wf-out", sport=20001):
    source, dest = ("198.18.40.2/32", "198.18.41.2/32") if f == 4 else ("fd42:40::2/128","fd42:41::2/128")
    return ns["normalized_rule"](dict(family=f, action="allow", protocol="tcp", source=source,
        destination=dest, portStart=None, portEnd=None, sourcePorts=[[sport,sport]],
        destinationPorts=[[20002,20002]], direction="route", interface=None,
        inputInterface=ingress, outputInterface=egress), set())
v4, v6, unsafe = rule(), rule(6,egress="wf-alt"), rule(sport=22)
create, replacement = rule(sport=20005), rule(egress="wf-alt")
lines = ["[ 1] 198.18.41.2 20002/tcp on wf-out ALLOW FWD 198.18.40.2 20001/tcp on wf-in",
         "[ 2] fd42:41::2 20002/tcp on wf-alt ALLOW FWD fd42:40::2 20001/tcp on wf-in",
         "[ 3] protected route", "[ 4] opaque external ALLOW FWD rule"]
entries = [(4,v4, "v4"), (6,v6,"v6"), (4,unsafe,"unsafe"), (4,None,"opaque")]
snapshot = ns["structured_rows"]({},lines,protected,entries)
snapshot["toggleSupported"]=True
snapshot["ruleCapabilities"]=qualified
for i,r in enumerate(snapshot["rules"],1): r["logicalPosition"]=i

# Execute actual read-only binding helpers with deterministic readbacks only.
class Readbacks(ns["Backend"]):
    def rule_interfaces(self): return links
    def route_reload_policy(self): return policy
    def forwarding_state(self,f,name=None): return name is None or name in eligible[f]
backend = Readbacks()
result = {"backend": REF,"sourceSha256":hashlib.sha256(source).hexdigest(),
 "qualified":qualified,"only6":only6,"disabled":disabled,"unqualified":unqualified,"one":one,"mismatch":old,
 "snapshot":snapshot,"v4":v4,"v6":v6,"create":create,"replacement":replacement,"protected":unsafe,
 "interfaceBindings":backend.interface_bindings(v4,replacement),"routeBindings":backend.route_bindings(v4,replacement),
 "createBindings":backend.route_bindings(create)}
pathlib.Path("frontend/route-capability-fixture.json").write_text(json.dumps(result,indent=2)+"\n", encoding="utf-8",newline="\n")
