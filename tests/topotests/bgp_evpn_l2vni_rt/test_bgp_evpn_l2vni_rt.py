#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# Copyright 2026 Red Hat, Inc.
#

"""
In AS 65001, the automatic route-target of VNI 100 is 65001:100. When it is
configured explicitly, it must not be lost when another one is added after it.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn]


def setup_module(mod):
    tgen = Topogen({None: "r1"}, mod.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(os.path.join(CWD, "r1/frr.conf"))
    tgen.start_router()


def teardown_module(mod):
    get_topogen().stop_topology()


def test_l2vni_rt_same_as_automatic():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    def _route_targets():
        output = tgen.gears["r1"].vtysh_cmd("show bgp l2vpn evpn vni 100 json")
        vni = json.loads(output)
        return {rt: sorted(vni.get(rt, [])) for rt in ("importRts", "exportRts")}

    rts = ["65001:100", "65002:100"]
    expected = {"importRts": rts, "exportRts": rts}
    _, result = topotest.run_and_expect(_route_targets, expected, count=30, wait=1)
    assert result == expected, "configured route-targets of VNI 100 were lost"


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
