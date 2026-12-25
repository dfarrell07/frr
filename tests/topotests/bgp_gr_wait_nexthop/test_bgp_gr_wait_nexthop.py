#!/usr/bin/env python
# SPDX-License-Identifier: ISC
# Copyright (c) 2026 Red Hat, Inc.
#                    Daniel Farrell

"""
A graceful restart must not delete routes whose next hop is not known yet.

r1 learns routes from r2 over iBGP. None of the next hops is r2's session
address. For the IPv4 ones r1 has to ask zebra. The IPv6 one is link-local,
which bgpd looks up itself, but in a later event. bgpd on r1 is killed and
restarted with -K. The tables are small, so r2's routes and End-of-RIB arrive
together, before all next hops are known. If bgpd reports the restart as
complete at that point, zebra removes retained routes from the kernel, and
bgpd adds them again a moment later.

Whether zebra gets to the removal before bgpd adds the routes again depends
on timing, so the test also checks the order of events in bgpd's log.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.common_config import kill_router_daemons, start_router_daemons, step
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd]

HOSTS = range(10, 110)
ROUTES = {"198.51.100.{}".format(i): "192.168.12.{}".format(i) for i in HOSTS}
PREFIX6 = "2001:db8:100::1"

SELECTION = "Starting deferred path selection for {}, #routes {}"
NH_UPDATE = "NH update for {}"
COMPLETE = "afi: {} safi: 1 Command ZEBRA_CLIENT_ROUTE_UPDATE_COMPLETE"


def setup_module(mod):
    tgen = Topogen({"s1": ("r1", "r2")}, mod.__name__)
    tgen.start_topology()
    for name, router in tgen.routers().items():
        router.load_frr_config(os.path.join(CWD, name, "frr.conf"))
    tgen.start_router()


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


def expect(func, value, count=60, wait=1):
    _, result = topotest.run_and_expect(func, value, count=count, wait=wait)
    assert result == value, result


def kernel_routes(router):
    routes = {}
    for line in router.cmd("ip -o route show proto bgp").splitlines():
        words = line.split()
        routes[words[0]] = words[words.index("via") + 1]
    return routes


def kernel_has_route6(router):
    return "via fe80:" in router.cmd("ip -6 -o route show {}".format(PREFIX6))


def gr_state(router):
    output = router.vtysh_cmd("show bgp router json", isjson=True)
    return output.get("bgpStartedGracefully"), output.get("grComplete")


def bgpd_log(tgen, name, start=0):
    path = os.path.join(tgen.logdir, name, "bgpd.log")
    with open(path, encoding="utf-8", errors="replace") as logf:
        logf.seek(start)
        return logf.read()


def test_routes_kept_until_nexthops_known():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    # While its own startup timer runs, r2 sets the R bit, and r1 does not
    # wait for End-of-RIB from such a peer. "no bgp shutdown" re-arms the
    # timer for the configured 1s.
    step("Add the routes on r2 and let it leave its startup window")
    config = ["configure terminal"]
    for i in HOSTS:
        config.append("route-map NH{} permit 10".format(i))
        config.append("set ip next-hop 192.168.12.{}".format(i))
    config.append("router bgp 65001\naddress-family ipv4 unicast")
    for i in HOSTS:
        config.append("network 198.51.100.{0}/32 route-map NH{0}".format(i))
    config.append("exit-address-family\nno bgp shutdown")
    r2.vtysh_multicmd("\n".join(config))
    expect(lambda: "Startup timer expired" in bgpd_log(tgen, "r2"), True)

    step("r1 installs the routes")
    expect(lambda: kernel_routes(r1), ROUTES)
    expect(lambda: kernel_has_route6(r1), True)

    step("Kill bgpd, zebra keeps the routes")
    kill_router_daemons(tgen, "r1", ["bgpd"])
    assert kernel_routes(r1) == ROUTES
    assert kernel_has_route6(r1)

    step("Restart bgpd with -K while watching the kernel table")
    logstart = os.path.getsize(os.path.join(tgen.logdir, "r1", "bgpd.log"))
    logpath = os.path.join(tgen.logdir, "r1", "route-monitor.log")
    with open(logpath, "w", encoding="utf-8") as logf:
        monitor = r1.popen(["ip", "-ts", "-o", "monitor", "route"], stdout=logf)
        try:
            r1.net.daemons_options["bgpd"] = "-K"
            start_router_daemons(tgen, "r1", ["bgpd"])
            r1.cmd("vtysh -f {}".format(os.path.join(CWD, "r1/frr.conf")))
            expect(lambda: gr_state(r1), (True, True))
            expect(lambda: kernel_routes(r1), ROUTES)
            expect(lambda: kernel_has_route6(r1), True)
        finally:
            monitor.terminate()
            monitor.wait()

    step("bgpd waited for r2 and for the next hops before it reported completion")
    log = bgpd_log(tgen, "r1", logstart)
    # Without these lines r1 did not wait for End-of-RIB from r2.
    assert SELECTION.format("IPv4 Unicast", len(ROUTES)) in log
    assert SELECTION.format("IPv6 Unicast", 1) in log

    early = log[: log.index(COMPLETE.format(1))]
    missing = [nh for nh in ROUTES.values() if NH_UPDATE.format(nh + "/") not in early]
    assert not missing, "IPv4 completion sent without next hops {}".format(missing)

    early = log[: log.index(COMPLETE.format(2))]
    assert NH_UPDATE.format("fe80:") in early, "IPv6 completion sent without next hop"

    step("No route left the kernel table")
    with open(logpath, encoding="utf-8") as logf:
        deleted = [line for line in logf if "Deleted" in line and "proto bgp" in line]
    assert not deleted, deleted


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
