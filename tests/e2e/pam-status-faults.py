#!/usr/bin/env python3
"""Actual helper compiled with isolated linker wrappers: deterministic tri-state faults."""
import os, struct, subprocess, sys
helper=sys.argv[1]
def call(scenario,password=b''):
    name=b'wf-fixture'
    frame=struct.pack('!HH',len(name),len(password))+name+password
    result=subprocess.run([helper],input=frame,env={**os.environ,'WF_STATUS_TEST_SCENARIO':scenario},capture_output=True,timeout=12)
    assert result.returncode==0,(scenario,result.returncode)
    return result.stdout
for case in ('active',):assert call(case)==b'1',case
for case in ('missing-user','system-user','missing-shadow','locked','disabled','empty-password','shadow-expired','account-expired','password-change','password-expired','pam-denied','pam-user-unknown'):
    assert call(case)==b'0',case
for case in ('nonroot','nss-error','shadow-error','malformed-shadow','pam-start-system','pam-system','pam-service','pam-abort','pam-auth-unavailable','pam-conversation','pam-memory','pam-end-error'):
    assert call(case)==b'?',case
for case in ('pam-start-system','pam-system','pam-service','pam-abort','login-denied','missing-user'):
    assert call(case,b'fixture-password')==b'0',case
assert call('active',b'fixture-password')==b'1'
print('PASS exact helper tri-state distinguishes definitive denial from operational NSS/PAM faults; ordinary login contract unchanged')
