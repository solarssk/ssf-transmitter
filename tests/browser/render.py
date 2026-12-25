import json
import re
import runpy
import sys
from dataclasses import replace
from pathlib import Path

import pytest

runpy.run_path("tests/conftest.py")
m = runpy.run_path("tests/test_admin_oidc.py")
mp = pytest.MonkeyPatch()
prov = m["provider"].__wrapped__(mp, m["signing_key"].__wrapped__())
# Use a synthetic long issuer in the real renderer to exercise wrapping,
# without changing the proxy URL or the mocked identity provider.
cfg = m["config"].settings
mp.setattr(m["config"], "settings", replace(cfg, ssf_issuer="https://issuer.example.test/" + "tenant-" * 32))
c = m["browser"].__wrapped__(prov)
pages = {}


def save(name):
    rsp = c.get(m["CONSOLE"], headers={"accept": "text/html"})
    clean = re.sub('name="csrf" value="[^"]+"', 'name="csrf" value=""', rsp.text)
    if "private-subject" in clean or "test-client-secret" in clean:
        raise RuntimeError("Unexpected private data in fixture")
    pages[name] = dict(
        body=clean,
        headers={"content-security-policy": rsp.headers["content-security-policy"]},
        contentType="text/html; charset=utf-8",
    )


save("login")
if prov.login(c).status_code != 303:
    raise RuntimeError("Fixture sign-in failed")
save("admin")
prov.claims["groups"] = [m["VIEWER"]]
if prov.login(c).status_code != 303:
    raise RuntimeError("Fixture sign-in failed")
save("viewer")
Path(sys.argv[1]).write_text(json.dumps(pages))
mp.undo()
