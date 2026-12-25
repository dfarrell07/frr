#!/usr/bin/env python
# SPDX-License-Identifier: ISC
# Copyright (c) 2026 Red Hat, Inc.
#                    Daniel Farrell

"""
End-of-RIB must end selection deferral after the startup window too.

r1 has graceful restart configured and starts without -K, so its startup
timer (restart-time) decides whether it is starting up. The selection
deferral timer (select-defer-time) runs much longer. r1 peers with r2 and
r3, which each originate one prefix.

late_eor: both peers come up inside the window, but their End-of-RIB comes
after it.

late_peers: no peer comes up inside the window. The first End-of-RIB must
not end deferral, or zebra would drop the retained routes of a peer that
has not come up yet.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.common_config import step
from lib.topogen import Topogen

pytestmark = [pytest.mark.bgpd]

PEERS = {"r2": "192.168.12.2", "r3": "192.168.13.3"}
PREFIXES = {"r2": "198.51.100.2/32", "r3": "198.51.100.3/32"}
STARTUP_END = "Startup timer expired"


def build_topo(tgen):
    for name in ("r1", "r2", "r3"):
        tgen.add_router(name)
    for name in PEERS:
        switch = tgen.add_switch("s" + name)
        switch.add_link(tgen.gears["r1"])
        switch.add_link(tgen.gears[name])


@pytest.fixture
def tgen(request):
    "Start the routers and let r2 and r3 leave their own startup window."
    tgen = Topogen(build_topo, request.node.name)
    try:
        tgen.start_topology()
        for name, router in tgen.routers().items():
            router.load_frr_config(os.path.join(CWD, name, "frr.conf"))
        tgen.start_router()
        if tgen.routers_have_failure():
            pytest.skip(tgen.errors)

        for router in tgen.routers().values():
            router.vtysh_cmd("debug bgp graceful-restart")
        # A helper in its startup window sets the R bit, and r1 does not
        # wait for End-of-RIB from such a peer.
        for name in PEERS:
            log = daemon_log(tgen, name)
            configure(tgen.gears[name], "no bgp shutdown")
            expect(lambda log=log: STARTUP_END in log(), True)
        yield tgen
    finally:
        tgen.stop_topology()


def expect(func, value, count=60, wait=1):
    _, result = topotest.run_and_expect(func, value, count=count, wait=wait)
    assert result == value, result


def configure(router, *commands):
    asn = 65000 + int(router.name[1:])
    router.vtysh_cmd(
        "configure terminal\nrouter bgp {}\n{}\n".format(asn, "\n".join(commands))
    )


def daemon_log(tgen, name):
    "Return a function that reads what bgpd logs from now on."
    path = os.path.join(tgen.logdir, name, "bgpd.log")
    start = os.path.getsize(path)

    def read():
        with open(path, encoding="utf-8", errors="replace") as logf:
            logf.seek(start)
            return logf.read()

    return read


def set_neighbor_up(tgen, name):
    peer = PEERS[name].rsplit(".", 1)[0] + ".1"
    configure(tgen.gears[name], "no neighbor {} shutdown".format(peer))


def neighbor(tgen, name):
    output = tgen.gears["r1"].vtysh_cmd(
        "show bgp neighbors {} json".format(PEERS[name]), isjson=True
    )
    return output.get(PEERS[name], {})


def deferral_running(tgen):
    timers = (
        neighbor(tgen, "r2")
        .get("gracefulRestartInfo", {})
        .get("ipv4Unicast", {})
        .get("timers", {})
    )
    return "selectionDeferralTimerRemaining" in timers


def eor_received(tgen, name):
    info = neighbor(tgen, name).get("gracefulRestartInfo", {})
    return info.get("endOfRibRecv", {}).get("ipv4Unicast", False)


def path_state(tgen, name):
    "Return None if r1 has no path, else whether the path is selected."
    output = tgen.gears["r1"].vtysh_cmd(
        "show bgp ipv4 unicast {} json".format(PREFIXES[name]), isjson=True
    )
    paths = output.get("paths", [])
    if not paths:
        return None
    return paths[0].get("bestpath", {}).get("overall", False)


def expect_selected(tgen):
    for name in PEERS:
        expect(lambda name=name: path_state(tgen, name), True)
    expect(lambda: deferral_running(tgen), False)


def test_late_eor(tgen):
    r1 = tgen.gears["r1"]

    step("Bring both peers up inside the startup window, without End-of-RIB")
    log = daemon_log(tgen, "r1")
    configure(r1, "no bgp shutdown")
    for name in PEERS:
        configure(tgen.gears[name], "bgp graceful-restart disable-eor")
        set_neighbor_up(tgen, name)
    for name in PEERS:
        expect(lambda name=name: path_state(tgen, name), False)
    assert STARTUP_END not in log(), "peers came up after the startup window"

    step("Let the startup window end while the deferral timer runs")
    expect(lambda: STARTUP_END in log(), True)
    assert deferral_running(tgen)

    step("Send End-of-RIB from r2, r1 still waits for r3")
    for name in PEERS:
        assert path_state(tgen, name) is False
        assert not eor_received(tgen, name)
        configure(tgen.gears[name], "no bgp graceful-restart disable-eor")
        tgen.gears[name].vtysh_cmd("clear bgp * soft out")
        expect(lambda name=name: eor_received(tgen, name), True)

    step("The last End-of-RIB ends deferral")
    expect_selected(tgen)


def test_late_peers(tgen):
    r1 = tgen.gears["r1"]

    step("Load r1's configuration and let the window end with no peer up")
    log = daemon_log(tgen, "r1")
    # A file load, not a terminal session, starts the deferral timer.
    r1.vtysh_multicmd("router bgp 65001\nno bgp shutdown", pretty_output=False)
    expect(lambda: STARTUP_END in log(), True)

    step("End-of-RIB from r2 alone must not end deferral")
    set_neighbor_up(tgen, "r2")
    expect(lambda: eor_received(tgen, "r2"), True)
    assert deferral_running(tgen), "deferral ended before r3 came up"

    step("End-of-RIB from r3 ends deferral")
    set_neighbor_up(tgen, "r3")
    expect(lambda: eor_received(tgen, "r3"), True)
    expect_selected(tgen)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
