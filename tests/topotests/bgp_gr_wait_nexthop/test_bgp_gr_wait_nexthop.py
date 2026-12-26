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


def test_nexthops_known_before_completion():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    def log(router):
        return router.net.getLog("log", "bgpd")

    def routes_installed():
        routes = r1.cmd("ip route show proto bgp; ip -6 route show proto bgp")
        return "198.51.100.1 " in routes and "2001:db8:100::1 " in routes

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
    for nexthop in ("192.168.12.2/", "2001:db8:12::2/"):
        expect_true(lambda: "NH update for " + nexthop in log(r1)[start:])

    # Hold back zebra's answers until every End-of-RIB has arrived
    r1.cmd("pkill -STOP -F /var/run/frr/zebra.pid")
    r2.vtysh_cmd(shutdown.format("no "))
    for afi in ("IPv4", "IPv6"):
        eor = "rcvd End-of-RIB for {} Unicast".format(afi)
        expect_true(lambda: eor in log(r1)[start:])
    r1.cmd("pkill -CONT -F /var/run/frr/zebra.pid")
    expect_true(
        lambda: r1.vtysh_cmd("show bgp router json", isjson=True).get("grComplete")
    )

    for afi, nexthop in ((1, "192.168.12.3/"), (2, "fe80:")):
        complete = "afi: {} safi: 1 Command ZEBRA_CLIENT_ROUTE_UPDATE_COMPLETE".format(
            afi
        )
        before = log(r1)[start:].split(complete)[0]
        assert "Defer route" in before
        assert "NH update for " + nexthop in before, "completed too early"

    expect_true(routes_installed)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
