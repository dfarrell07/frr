#!/usr/bin/env python
# SPDX-License-Identifier: ISC
# Copyright (c) 2026 Red Hat, Inc.
#                    Daniel Farrell

"""
After a graceful restart, bgpd must know its next hops before it completes.

r1 learns one IPv4 and one IPv6 route from r2 over iBGP. Neither next hop is
r2's session address: r1 asks zebra about the IPv4 one, and looks at the
interface for the IPv6 one, which is link-local. After bgpd on r1 restarts
with -K, each route arrives together with its End-of-RIB. If bgpd sends
UPDATE_COMPLETE before it knows the next hop, it has not selected the route,
and zebra deletes it from the kernel. The deletion depends on timing, so check
the order in the log.

The IPv6 route is checked once more without the IPv4 neighbor, so that no IPv4
registration holds its selection back. A last run kills zebra before it can
answer: bgpd must then complete without waiting for the deferral timer.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.common_config import kill_router_daemons, start_router_daemons
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd]


def setup_module(mod):
    tgen = Topogen({"s1": ("r1", "r2")}, mod.__name__)
    tgen.start_topology()
    for name, router in tgen.routers().items():
        router.load_frr_config(os.path.join(CWD, name, "frr.conf"))
    tgen.start_router()


def teardown_module(mod):
    get_topogen().stop_topology()


def expect_true(func):
    _, result = topotest.run_and_expect(func, True, count=60, wait=1)
    assert result is True


@pytest.mark.parametrize("case", ["both", "ipv6_only", "zebra_lost"])
def test_nexthops_known_before_completion(case):
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    def log(router):
        return router.net.getLog("log", "bgpd")

    prefixes = ["198.51.100.1 ", "2001:db8:100::1 "]

    def routes_installed():
        routes = r1.cmd("ip route show proto bgp; ip -6 route show proto bgp")
        return all(prefix in routes for prefix in prefixes)

    # An earlier case may have removed a neighbor
    r1.cmd("vtysh -f {}".format(os.path.join(CWD, "r1/frr.conf")))
    # r1 waits for End-of-RIB only from a peer that is not restarting itself
    r2.vtysh_cmd("configure terminal\nrouter bgp 65001\nno bgp shutdown")
    expect_true(lambda: "Startup timer expired" in log(r2))
    expect_true(routes_installed)

    kill_router_daemons(tgen, "r1", ["bgpd"])
    shutdown = (
        "configure terminal\nrouter bgp 65001\n{0}neighbor 192.168.12.1 shutdown\n"
        "{0}neighbor 2001:db8:12::1 shutdown"
    )
    r2.vtysh_cmd(shutdown.format(""))
    start = len(log(r1))
    r1.net.daemons_options["bgpd"] = "-K"
    start_router_daemons(tgen, "r1", ["bgpd"])
    r1.cmd("vtysh -f {}".format(os.path.join(CWD, "r1/frr.conf")))
    afis = {"IPv4": (1, "192.168.12.2/", "192.168.12.3/")}
    afis["IPv6"] = (2, "2001:db8:12::2/", "fe80:")
    if case == "ipv6_only":
        r1.vtysh_cmd(
            "configure terminal\nrouter bgp 65001\nno neighbor 192.168.12.2"
        )
        del afis["IPv4"]
        del prefixes[0]
    for _, nexthop, _ in afis.values():
        expect_true(lambda: "NH update for " + nexthop in log(r1)[start:])

    # Hold back zebra's answers until every End-of-RIB has arrived
    try:
        r1.cmd_raises("pkill -STOP -F /var/run/frr/zebra.pid")
        r2.vtysh_cmd(shutdown.format("no "))
        for afi in afis:
            eor = "rcvd End-of-RIB for {} Unicast".format(afi)
            expect_true(lambda: eor in log(r1)[start:])
        if case == "zebra_lost":
            r1.cmd_raises("pkill -KILL -F /var/run/frr/zebra.pid")
    finally:
        r1.cmd("pkill -CONT -F /var/run/frr/zebra.pid")
    # Far less than the default select-defer-time
    expect_true(
        lambda: r1.vtysh_cmd("show bgp router json", isjson=True).get("grComplete")
    )

    if case == "zebra_lost":
        start_router_daemons(tgen, "r1", ["zebra"])
        return

    for afi, _, nexthop in afis.values():
        complete = "afi: {} safi: 1 Command ZEBRA_CLIENT_ROUTE_UPDATE_COMPLETE".format(
            afi
        )
        tail = log(r1)[start:]
        assert complete in tail
        before = tail.split(complete)[0]
        assert "Defer route" in before
        assert "NH update for " + nexthop in before, "completed too early"

    expect_true(routes_installed)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
