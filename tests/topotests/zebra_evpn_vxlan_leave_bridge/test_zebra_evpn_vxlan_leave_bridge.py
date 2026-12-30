#!/usr/bin/env python
# SPDX-License-Identifier: ISC

"""
A VxLAN interface leaving its bridge must take the remote neighbors of its
L2-VNI off the SVI, which stays up.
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

pytestmark = [pytest.mark.bgpd]

HOST_IP = "192.168.10.50"
HOST_MAC = "00:aa:bb:cc:dd:02"


def build_topo(tgen):
    tgen.add_router("r1")
    tgen.add_router("r2")

    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    for number in (1, 2):
        router = tgen.gears["r{}".format(number)]
        for cmd in (
            "ip addr add 10.0.0.{}/32 dev lo".format(number),
            "ip link add br10 type bridge vlan_filtering 1 vlan_default_pvid 0",
            "ip link set br10 up",
            "ip link add vxlan10 type vxlan id 10 dstport 4789 local 10.0.0.{} nolearning".format(
                number
            ),
            "ip link set vxlan10 master br10",
            "bridge vlan add dev vxlan10 vid 10 pvid untagged",
            "ip link set vxlan10 up",
            "ip link add host0 type dummy",
            "ip link set host0 master br10",
            "bridge vlan add dev host0 vid 10 pvid untagged",
            "ip link set host0 up",
            "bridge vlan add dev br10 vid 10 self",
            "ip link add vlan10 link br10 type vlan id 10",
            "ip addr add 192.168.10.{}/24 dev vlan10".format(number),
            "ip link set vlan10 up",
        ):
            router.cmd_raises(cmd)

        router.load_frr_config(os.path.join(CWD, "r{}/frr.conf".format(number)))

    tgen.start_router()


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


def _neighbor_on_svi(router):
    output = json.loads(router.cmd_raises("ip -json neigh show dev vlan10"))
    return any(entry.get("dst") == HOST_IP for entry in output)


def test_remote_neighbors_removed():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    r2.cmd_raises("bridge fdb add {} dev host0 master static vlan 10".format(HOST_MAC))
    r2.cmd_raises(
        "ip neigh replace {} lladdr {} dev vlan10 nud permanent".format(
            HOST_IP, HOST_MAC
        )
    )

    _, result = topotest.run_and_expect(
        lambda: _neighbor_on_svi(r1), True, count=60, wait=1
    )
    assert result, "r1 did not install the neighbor of r2"

    r1.cmd_raises("ip link set vxlan10 nomaster")

    _, result = topotest.run_and_expect(
        lambda: _neighbor_on_svi(r1), False, count=30, wait=1
    )
    assert result is False, "r1 left the remote neighbor on vlan10"


def test_memory_leak():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
