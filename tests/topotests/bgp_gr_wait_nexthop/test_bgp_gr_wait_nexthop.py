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

Repeat with a prior answer for the IPv4 address, either for import checking
or before requiring connected resolution. Also check IPv6 on its own and
recovery when zebra dies before answering.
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


@pytest.mark.parametrize(
    "case", ["both", "ipv6_only", "import_check", "connected", "zebra_lost"]
)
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

    def gr_complete():
        return r1.vtysh_cmd("show bgp router json", isjson=True, daemon="bgpd").get(
            "grComplete"
        )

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
    config = "configure terminal\nrouter bgp 65001\n"
    if case == "ipv6_only":
        r1.vtysh_cmd(config + "no neighbor 192.168.12.2")
        del afis["IPv4"]
        del prefixes[0]
    elif case == "connected":
        # The link-local interface event can revalidate an old IPv4 next hop.
        r1.vtysh_cmd(config + "no neighbor 2001:db8:12::2")
        del afis["IPv6"]
        del prefixes[1]
    for _, nexthop, _ in afis.values():
        expect_true(lambda: "NH update for " + nexthop in log(r1)[start:])

    if case in ("import_check", "zebra_lost"):
        # Use a separate import on reconnect to check both cache walks.
        network = "192.168.12.3" if case == "import_check" else "192.168.12.4"
        ipv4 = config + "bgp network import-check\naddress-family ipv4 unicast\n"
        r1.vtysh_cmd(ipv4 + "network " + network + "/32")
        expect_true(lambda: "NH update for " + network + "/" in log(r1)[start:])
    elif case == "connected":
        # Track the route's next hop as an eBGP peer, without awaiting its EOR.
        r1.vtysh_cmd(
            config + "neighbor 192.168.12.3 remote-as 65002\n"
            "neighbor 192.168.12.3 graceful-restart-disable\n"
            "neighbor 192.168.12.3 disable-connected-check"
        )
        expect_true(
            lambda: "192.168.12.3 valid"
            in r1.vtysh_cmd("show bgp nexthop 192.168.12.3")
        )

    # Hold back zebra's answers until every End-of-RIB has arrived
    start = len(log(r1))
    try:
        r1.cmd_raises("pkill -STOP -F /var/run/frr/zebra.pid")
        if case == "connected":
            r1.vtysh_cmd(
                config + "no neighbor 192.168.12.3 disable-connected-check",
                daemon="bgpd",
            )
            expect_true(
                lambda: "Must be Connected"
                in r1.vtysh_cmd("show bgp nexthop 192.168.12.3", daemon="bgpd")
            )
            assert "Allocated bnc 192.168.12.3/" not in log(r1)[start:]
        r2.vtysh_cmd(shutdown.format("no "))
        for afi in afis:
            eor = "rcvd End-of-RIB for {} Unicast".format(afi)
            expect_true(lambda: eor in log(r1)[start:])
        if "IPv4" in afis:
            assert gr_complete() is False
        if case == "zebra_lost":
            r1.cmd_raises("pkill -KILL -F /var/run/frr/zebra.pid")
    finally:
        r1.cmd("pkill -CONT -F /var/run/frr/zebra.pid")
    # Far less than the default select-defer-time
    expect_true(gr_complete)

    if case == "zebra_lost":
        start = len(log(r1))
        start_router_daemons(tgen, "r1", ["zebra"])
        for address in ("192.168.12.3", network):
            expect_true(lambda: "NH update for " + address + "/" in log(r1)[start:])
        # A retained kernel route alone does not prove zebra learned it again.
        assert topotest.router_json_cmp_retry(
            r1,
            "show ip route 198.51.100.1/32 json",
            {"198.51.100.1/32": [{"protocol": "bgp", "selected": True}]},
            retry_timeout=60,
        )
        expect_true(routes_installed)
        r1.vtysh_cmd(ipv4 + "no network " + network + "/32")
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
    if case == "import_check":
        r1.vtysh_cmd(ipv4 + "no network " + network + "/32")
    elif case == "connected":
        r1.vtysh_cmd(config + "no neighbor 192.168.12.3")


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
