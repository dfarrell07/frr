#!/usr/bin/env python
# SPDX-License-Identifier: ISC

"""
UPDATEs held back during graceful restart must be sent as soon as the last
pending instance completes it, by its timer or by being deleted.
"""

import json
import os
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd]


def build_topo(tgen):
    switch = tgen.add_switch("s1")
    for rname in ("r1", "r2", "r3"):
        switch.add_link(tgen.add_router(rname))


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    for rname in ("r1", "r3"):
        router = tgen.gears[rname]
        router.cmd_raises("ip link add blue type vrf table 10")
        router.cmd_raises("ip link set blue up")
        router.net.daemons_options["bgpd"] = "-K"

    for rname, router in tgen.routers().items():
        router.load_frr_config(os.path.join(CWD, "{}/frr.conf".format(rname)))

    tgen.start_router()


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


def _json(router, command):
    try:
        return json.loads(router.vtysh_cmd(command))
    except ValueError:
        return {}


def _has_route(router, prefix):
    command = "show bgp ipv4 unicast {} json".format(prefix)
    return bool(_json(router, command).get("paths"))


def _gr_complete(router):
    return bool(_json(router, "show bgp router json").get("grComplete"))


def _check_held(router, r2, address, prefix):
    def _established():
        command = "show bgp neighbors {} json".format(address)
        return _json(r2, command).get(address, {}).get("bgpState") == "Established"

    _, result = topotest.run_and_expect(_established, True, count=60, wait=1)
    assert result, "r2: no session with {}".format(router.name)

    # vrf blue is still pending: nothing is advertised
    time.sleep(5)
    assert not _has_route(r2, prefix), "advertised before graceful restart completed"
    assert not _gr_complete(router)


def _check_released(router, r2, prefix):
    # Longer than r3's select-defer-time
    _, result = topotest.run_and_expect(
        lambda: _gr_complete(router), True, count=150, wait=1
    )
    assert result, "graceful restart did not complete"
    _, result = topotest.run_and_expect(
        lambda: _has_route(r2, prefix), True, count=20, wait=3
    )
    assert result, "{} still holds back its UPDATE".format(router.name)


# First: r3's select-defer-time is running
def test_updates_released_by_timer():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]
    r3 = tgen.gears["r3"]

    _check_held(r3, r2, "192.168.1.3", "10.3.0.0/24")
    _check_released(r3, r2, "10.3.0.0/24")

    # r3 sends no End-of-RIB (disable-eor), and must not keep waiting to send it
    neighbor = _json(r2, "show bgp neighbors 192.168.1.3 json")["192.168.1.3"]
    status = neighbor["gracefulRestartInfo"]["ipv4Unicast"]["endOfRibStatus"]
    assert not status["endOfRibRecv"], "r3 sent End-of-RIB with disable-eor"
    _, result = topotest.run_and_expect(
        lambda: "bgp_generate_updgrp_packets" in r3.vtysh_cmd("show event timers"),
        False,
        count=20,
        wait=1,
    )
    assert result is False, "r3 keeps scheduling packet generation"

    def generations():
        output = r3.vtysh_cmd("show event cpu")
        return [l for l in output.splitlines() if "bgp_generate_updgrp_packets" in l]

    before = generations()
    assert before, "r3 has not generated any packet"
    time.sleep(5)
    assert generations() == before, "r3 keeps generating packets"


def test_updates_released_by_delete():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    _check_held(r1, r2, "192.168.1.1", "10.1.0.0/24")
    r1.vtysh_cmd("""
        configure terminal
        no router bgp 65001 vrf blue
        """)
    _check_released(r1, r2, "10.1.0.0/24")


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
