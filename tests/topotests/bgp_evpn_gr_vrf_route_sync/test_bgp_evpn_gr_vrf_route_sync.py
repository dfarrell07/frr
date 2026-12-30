#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 by NVIDIA Corporation
#                       Sougata Barik <sougatab@nvidia.com>
#
#   +-------+       +----+  EVPN  +----+
#   | host1 +-------+ r1 +--------+ r2 |
#   +-------+       +----+        +----+
#
# host1 sits in L2VNI 100 behind r1, so r1 advertises IPv4 and IPv6 EVPN
# type-2 MAC/IP routes for it. Both L2VNI 100 and L3VNI 1000 belong to
# vrf-blue. r2 has a vrf-blue BGP instance without any peers that only
# imports the host routes from EVPN.
#
# r2 restarts zebra and bgpd gracefully. zebra keeps the vrf-blue host routes
# as stale and sweeps them when bgpd sends UPDATE_COMPLETE for vrf-blue. r1
# keeps its session to r2 shut for a while, so the EVPN instance of r2 is
# still deferring path selection when the vrf-blue configuration is loaded.
# The peerless vrf-blue instance must hold UPDATE_COMPLETE until the EVPN
# instance completes its deferred bestpath, otherwise zebra deletes the
# imported host routes from the RIB and the kernel before bgpd imports them
# again.

import functools
import json
import os
import re
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.common_config import kill_router_daemons, start_router_daemons
from lib.topogen import Topogen, get_topogen
from lib.topolog import logger

pytestmark = [pytest.mark.bgpd]

HOST1_MAC = "00:00:5e:00:53:11"
HOST1_V4 = "203.0.113.11"
HOST1_V6 = "2001:db8:1::11"
HOST1_PREFIXES = {f"{HOST1_V4}/32": 1, f"{HOST1_V6}/128": 2}
VRF_TABLE = 10
# Time r2 runs with the EVPN deferral open after loading its configuration,
# long enough for zebra to act on a vrf-blue UPDATE_COMPLETE.
EVPN_HOLD_TIME = 5
# GR restart-time of r1. r1 sets the R-bit until its startup timer, armed
# with this value, expires, and r2 does not wait for EORs from a peer that
# set the R-bit.
R1_RESTART_TIME = 5

PENDING_RE = re.compile(
    r"Client bgp vrf vrf-blue\(\d+\) route update pending for AFI (\d+)"
)
COMPLETE_RE = re.compile(
    r"Client bgp vrf vrf-blue\(\d+\) route update complete for AFI (\d+)"
)
EVPN_COMPLETE_RE = re.compile(
    r"Client bgp vrf default\(0\) route update complete for AFI 3,"
)
STALE_DELETE_RE = re.compile(r"Client bgp stale route (\S+) is deleted")


def build_topo(tgen):
    tgen.add_router("r1")
    tgen.add_router("r2")
    tgen.add_host("host1", f"{HOST1_V4}/24", "via 203.0.113.1")
    tgen.add_link(tgen.gears["r1"], tgen.gears["r2"], "r1-eth0", "r2-eth0")
    tgen.add_link(tgen.gears["r1"], tgen.gears["host1"], "r1-eth1", "host1-eth0")
    tgen.add_link(tgen.gears["r1"], tgen.gears["r2"], "r1-eth2", "r2-eth1")


def _add_vxlan_bridge(node, vni, vtep):
    node.cmd_raises(
        f"ip link add vxlan{vni} type vxlan id {vni} dstport 4789 local {vtep}"
        " nolearning"
    )
    node.cmd_raises(f"ip link add name br{vni} type bridge stp_state 0")
    node.cmd_raises(f"ip link set dev vxlan{vni} master br{vni}")
    node.cmd_raises(f"ip link set dev br{vni} master vrf-blue")
    node.cmd_raises(f"ip link set up dev br{vni}")
    node.cmd_raises(f"ip link set up dev vxlan{vni}")


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    host1 = tgen.net["host1"]
    host1.cmd_raises("ip link set dev host1-eth0 down")
    host1.cmd_raises(f"ip link set dev host1-eth0 address {HOST1_MAC}")
    host1.cmd_raises("ip link set dev host1-eth0 up")
    host1.cmd_raises(f"ip -6 addr add {HOST1_V6}/64 dev host1-eth0 nodad")

    pe_suffix = {"r1": "1", "r2": "2"}
    for name, suffix in pe_suffix.items():
        node = tgen.net[name]
        node.cmd_raises(f"ip link add vrf-blue type vrf table {VRF_TABLE}")
        node.cmd_raises("ip link set dev vrf-blue up")
        _add_vxlan_bridge(node, 1000, f"192.0.2.{suffix}")
        _add_vxlan_bridge(node, 100, f"192.0.2.{suffix}")
        node.cmd_raises(f"ip addr add 203.0.113.{suffix}/24 dev br100")
        node.cmd_raises(f"ip -6 addr add 2001:db8:1::{suffix}/64 dev br100 nodad")
        node.cmd_raises("sysctl -w net.ipv4.ip_forward=1")
        node.cmd_raises("sysctl -w net.ipv6.conf.all.forwarding=1")

    r1 = tgen.net["r1"]
    r1.cmd_raises("ip link set dev r1-eth1 master br100")
    r1.cmd_raises("ip link set dev r1-eth1 up")

    tgen.net["r2"].cmd_raises("ip link set dev r2-eth1 master vrf-blue")

    for rname, router in tgen.routers().items():
        router.load_frr_config(os.path.join(CWD, f"{rname}/frr.conf"))

    tgen.start_router()


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


def _established(router, family, neighbor):
    output = json.loads(router.vtysh_cmd(f"show bgp {family} summary json"))
    peer = output.get("peers", {}).get(neighbor, {})
    return peer.get("state") == "Established"


def _prime_host1_neighbors(tgen):
    host1 = tgen.net["host1"]
    host1.cmd("ping -c 2 -W 1 203.0.113.1")
    host1.cmd("ping -6 -c 2 -W 1 2001:db8:1::1")


def _missing_host1_routes(router):
    missing = []
    for cmd, prefix in (
        ("show ip route vrf vrf-blue json", f"{HOST1_V4}/32"),
        ("show ipv6 route vrf vrf-blue json", f"{HOST1_V6}/128"),
    ):
        if prefix not in json.loads(router.vtysh_cmd(cmd)):
            missing.append(f"rib {prefix}")
    for family, prefix in (("-4", f"{HOST1_V4}/32"), ("-6", f"{HOST1_V6}/128")):
        output = router.cmd(f"ip {family} route show table {VRF_TABLE} {prefix}")
        if not output.strip():
            missing.append(f"kernel {prefix}")
    return missing or None


def _wait_for_host1_routes(tgen, router):
    def _check():
        _prime_host1_neighbors(tgen)
        return _missing_host1_routes(router)

    _, result = topotest.run_and_expect(_check, None, count=60, wait=1)
    assert result is None, f"{router.name}: vrf-blue is missing {result}"


def _zebra_log(router):
    return os.path.join(router.logdir, router.name, "zebra.log")


def _route_sync_events(router, offset):
    """
    Replay the zebra log of `router` from `offset`.

    Returns a dict with the vrf-blue UPDATE_PENDING and UPDATE_COMPLETE
    counts per AFI, the vrf-blue UPDATE_COMPLETEs received before the EVPN
    UPDATE_COMPLETE of the default instance, the vrf-blue AFIs reopened by an
    UPDATE_PENDING after their UPDATE_COMPLETE, and the host1 prefixes zebra
    deleted as stale.
    """
    events = {
        "pending": {},
        "complete": {},
        "before_evpn": [],
        "reopened": set(),
        "stale_deleted": [],
        "evpn_complete": False,
    }
    completed = set()

    with open(_zebra_log(router), "r", errors="replace") as logf:
        logf.seek(offset)
        for line in logf:
            if EVPN_COMPLETE_RE.search(line):
                events["evpn_complete"] = True
                continue
            match = STALE_DELETE_RE.search(line)
            if match:
                if match.group(1) in HOST1_PREFIXES:
                    events["stale_deleted"].append(match.group(1))
                continue
            match = PENDING_RE.search(line)
            if match:
                afi = int(match.group(1))
                events["pending"][afi] = events["pending"].get(afi, 0) + 1
                if afi in completed:
                    events["reopened"].add(afi)
                continue
            match = COMPLETE_RE.search(line)
            if match:
                afi = int(match.group(1))
                events["complete"][afi] = events["complete"].get(afi, 0) + 1
                completed.add(afi)
                if not events["evpn_complete"]:
                    events["before_evpn"].append(afi)

    return events


def _kernel_deleted_host1_routes(monitor_file):
    deleted = []
    with open(monitor_file, "r", errors="replace") as monf:
        for line in monf:
            if not line.startswith("Deleted"):
                continue
            for prefix in HOST1_PREFIXES:
                host = prefix.split("/")[0]
                if re.search(rf"\s{re.escape(host)}(/\d+)?\s", line):
                    deleted.append(line.strip())
    return deleted


def _start_gr_daemon(tgen, daemon):
    r2 = tgen.gears["r2"]
    opts = r2.net.daemons_options.get(daemon, "")
    r2.net.daemons_options[daemon] = f"{opts} -K".strip()
    try:
        start_router_daemons(tgen, "r2", [daemon])
    finally:
        r2.net.daemons_options[daemon] = opts


def test_evpn_session_and_routes():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]

    test_func = functools.partial(_established, r2, "l2vpn evpn", "192.0.2.1")
    result, _ = topotest.run_and_expect(test_func, True, count=60, wait=1)
    assert result, "r2: EVPN session with r1 not established"

    _wait_for_host1_routes(tgen, r2)
    logger.info("r2 imported host1 type-2 routes into vrf-blue")


# The second run gives vrf-blue a peer without graceful restart, so that the VRF
# is done with its own peers before EVPN completes. The third restarts zebra
# once more while the peerless vrf-blue waits: bgpd must tell the new zebra
# again that vrf-blue has not completed. bgpd does not give the new zebra the GR
# capability of the default instance again, so zebra does not log when the EVPN
# instance completes: check that vrf-blue does not complete while it is held.
# In the last one the peer of vrf-blue has graceful restart disabled and only
# comes up while the VRF waits: vrf-blue must stay enabled in zebra.
@pytest.mark.parametrize(
    "vrf_peer,zebra_restart",
    [(False, False), (True, False), (False, True), ("late", False)],
)
def test_vrf_routes_kept_over_graceful_restart(vrf_peer, zebra_restart, request):
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]
    daemons = ["zebra", "bgpd"]
    monitor_file = os.path.join(r2.logdir, r2.name, "ip-monitor-route.log")

    # The startup timer of a new instance always uses the default restart
    # time, re-arm it with R1_RESTART_TIME and let it expire.
    r1.vtysh_cmd("""
        configure terminal
        router bgp 65001
         bgp shutdown
         no bgp shutdown
        """)
    time.sleep(R1_RESTART_TIME + 1)
    test_func = functools.partial(_established, r2, "l2vpn evpn", "192.0.2.1")
    result, _ = topotest.run_and_expect(test_func, True, count=60, wait=1)
    assert result, "r2: EVPN session with r1 not re-established"

    _wait_for_host1_routes(tgen, r2)
    monitor_pid = r2.cmd(f"ip -o monitor route > {monitor_file} 2>&1 & echo $!").strip()

    # Both runs write the same file: stop the monitor even if this one fails.
    request.addfinalizer(lambda: r2.cmd(f"kill {monitor_pid}"))

    kill_router_daemons(tgen, "r2", daemons, save_config=False)
    offset = os.path.getsize(_zebra_log(r2))

    # Keep the EVPN deferral of r2 open by not letting the session come up.
    r1.vtysh_cmd("""
        configure terminal
        router bgp 65001
         neighbor 192.0.2.2 shutdown
        """)

    # The sweep only removes routes strictly older than the restart
    # time, which has one second resolution.
    _start_gr_daemon(tgen, "zebra")
    time.sleep(2)
    _start_gr_daemon(tgen, "bgpd")
    config = os.path.join(r2.logdir, r2.name, "restart.conf")
    r2.cmd(f"cp {os.path.join(CWD, 'r2/frr.conf')} {config}")
    if vrf_peer:
        r2.cmd(
            "printf 'router bgp 65002 vrf vrf-blue\n"
            f" neighbor 10.0.0.1 remote-as 65001\n' >> {config}"
        )
    if vrf_peer == "late":
        r2.cmd(
            "printf ' neighbor 10.0.0.1 graceful-restart-disable\n"
            f" neighbor 10.0.0.1 shutdown\n' >> {config}"
        )
    r2.cmd(f"vtysh -f {config}")

    def _vrf_pending_sent():
        events = _route_sync_events(r2, offset)
        return all(events["pending"].get(afi, 0) for afi in (1, 2))

    result, _ = topotest.run_and_expect(_vrf_pending_sent, True, count=60, wait=1)
    assert result, "r2: vrf-blue did not send UPDATE_PENDING after restart"
    # Only what happens during the EVPN wait counts, not the config load before it
    held_offset = os.path.getsize(_zebra_log(r2))
    if vrf_peer == "late":
        r2.vtysh_cmd("""
            configure terminal
            router bgp 65002 vrf vrf-blue
             no neighbor 10.0.0.1 shutdown
            """)
    if vrf_peer:
        test_func = functools.partial(
            _established, r2, "vrf vrf-blue ipv4 unicast", "10.0.0.1"
        )
        result, _ = topotest.run_and_expect(test_func, True, count=60, wait=1)
        assert result, "r2: vrf-blue session with r1 not established"
    if vrf_peer == "late":
        r2.vtysh_cmd("clear bgp vrf vrf-blue 10.0.0.1")
        result, _ = topotest.run_and_expect(test_func, True, count=60, wait=1)
        assert result, "r2: vrf-blue session with r1 not re-established"
    time.sleep(EVPN_HOLD_TIME)
    with open(_zebra_log(r2), "r", errors="replace") as logf:
        logf.seek(held_offset)
        disabled = "instance GR disabled" in logf.read()
    assert not disabled, "r2: GR of an instance disabled while EVPN is held"

    if zebra_restart:
        kill_router_daemons(tgen, "r2", ["zebra"], save_config=False)
        # Judge only what the new zebra hears
        offset = os.path.getsize(_zebra_log(r2))
        _start_gr_daemon(tgen, "zebra")
        result, _ = topotest.run_and_expect(_vrf_pending_sent, True, count=60, wait=1)
        assert result, "r2: vrf-blue did not send UPDATE_PENDING to the new zebra"
        time.sleep(EVPN_HOLD_TIME)
        complete = _route_sync_events(r2, offset)["complete"]
        assert not complete, f"r2: vrf-blue completed while EVPN is held: {complete}"

    r1.vtysh_cmd("""
        configure terminal
        router bgp 65001
         no neighbor 192.0.2.2 shutdown
        """)

    test_func = functools.partial(_established, r2, "l2vpn evpn", "192.0.2.1")
    result, _ = topotest.run_and_expect(test_func, True, count=120, wait=1)
    assert result, "r2: EVPN session with r1 not re-established after restart"

    def _route_sync_done():
        events = _route_sync_events(r2, offset)
        # bgpd may tell a restarted zebra more than once that a VRF is pending
        if zebra_restart:
            return all(events["complete"].get(afi, 0) == 1 for afi in (1, 2))
        return (
            all(
                events["complete"].get(afi, 0) >= events["pending"].get(afi, 0) > 0
                for afi in (1, 2)
            )
            and events["evpn_complete"]
        )

    result, _ = topotest.run_and_expect(_route_sync_done, True, count=120, wait=1)
    _wait_for_host1_routes(tgen, r2)

    if vrf_peer == "late":

        def _held_disable_sent():
            with open(_zebra_log(r2), "r", errors="replace") as logf:
                logf.seek(held_offset)
                return (
                    "Instance info is being deleted for client bgp vrf vrf-blue"
                    in logf.read()
                )

        # zebra sweeps nothing for a VRF once it has dropped its GR state
        result_held, _ = topotest.run_and_expect(
            _held_disable_sent, True, count=30, wait=1
        )
        assert result_held, "r2: GR disable not sent after the EVPN wait"
        missing = _missing_host1_routes(r2)
        assert not missing, f"r2: routes lost after the held GR disable: {missing}"

    # The monitor has caught up once it reports a change made after the others
    r2.cmd_raises("ip route add blackhole 198.18.0.1/32")
    r2.cmd_raises("ip route del blackhole 198.18.0.1/32")

    def _monitor_caught_up():
        with open(monitor_file, "r", errors="replace") as monf:
            return "198.18.0.1" in monf.read()

    result_monitor, _ = topotest.run_and_expect(
        _monitor_caught_up, True, count=30, wait=1
    )
    assert result_monitor, "r2: the route monitor did not report the last change"

    events = _route_sync_events(r2, offset)
    kernel_deleted = _kernel_deleted_host1_routes(monitor_file)
    logger.info(f"r2 vrf-blue GR route sync events: {events}")
    logger.info(f"r2 kernel deletes of host1 routes: {kernel_deleted}")

    assert result, f"r2: vrf-blue GR route sync did not finish: {events}"

    assert not events["stale_deleted"], (
        "r2: zebra deleted the EVPN-imported vrf-blue routes "
        f"{events['stale_deleted']} as stale during graceful restart"
    )
    assert not kernel_deleted, (
        "r2: vrf-blue host routes were removed from the kernel during "
        f"graceful restart: {kernel_deleted}"
    )
    assert zebra_restart or not events["before_evpn"], (
        "r2: vrf-blue sent UPDATE_COMPLETE for AFI "
        f"{events['before_evpn']} before the EVPN instance completed"
    )
    assert not events["reopened"], (
        "r2: vrf-blue sent UPDATE_PENDING for AFI "
        f"{sorted(events['reopened'])} after its UPDATE_COMPLETE"
    )
    assert not zebra_restart or events["complete"] == {1: 1, 2: 1}, (
        f"r2: vrf-blue did not send one UPDATE_COMPLETE per AFI: {events['complete']}"
    )
    assert zebra_restart or events["pending"] == events["complete"], (
        "r2: vrf-blue UPDATE_PENDING and UPDATE_COMPLETE counts differ "
        f"(pending={events['pending']}, complete={events['complete']})"
    )


def _zebra_sync(router, vrf):
    clients = json.loads(router.vtysh_cmd("show zebra client json"))
    for client in clients.get("bgp", []):
        for info in client.get("gracefulRestartInfo", []):
            if info["vrf"] == vrf:
                return {af["afi"]: af["routeSync"] for af in info["afis"]}
    return {}


@pytest.mark.parametrize("case", ["ipv4-only", "reconnect", "vrf-down"])
def test_vrf_sync_lifetime(case, monkeypatch):
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    # Withhold both sessions. Let r1's R-bit expire before it helps r2.
    r1.vtysh_cmd("""
        configure terminal
        router bgp 65001
         bgp shutdown
         neighbor 192.0.2.2 shutdown
         neighbor 10.0.0.2 shutdown
         no bgp shutdown
        """)
    time.sleep(R1_RESTART_TIME + 1)

    # Load exactly one configuration. Reapplying frr.conf when just zebra
    # restarts would start another round of deferral in bgpd.
    monkeypatch.setattr(r2.net, "skip_unified_vtysh", True)
    kill_router_daemons(tgen, "r2", ["zebra", "bgpd"], save_config=False)
    _start_gr_daemon(tgen, "zebra")
    _start_gr_daemon(tgen, "bgpd")
    bgp_log = os.path.join(r2.logdir, r2.name, "bgpd.log")
    offset = os.path.getsize(bgp_log)
    config = os.path.join(r2.logdir, r2.name, "lifetime.conf")
    with open(os.path.join(CWD, "r2/frr.conf")) as source:
        cfg = source.read()
    if case == "ipv4-only":
        cfg = cfg.replace(" vni 1000\n", "")
        cfg = re.sub(
            r" address-family l2vpn evpn.*? exit-address-family", "", cfg, flags=re.S
        )
    elif case == "reconnect":
        cfg += "router bgp 65002 vrf vrf-blue\n neighbor 10.0.0.1 remote-as 65001\n"
    else:
        cfg += """router bgp 65002
 no bgp network import-check
 address-family ipv4 unicast
  network 198.18.2.2/32
 exit-address-family
"""
    r2.cmd_raises(f"cat > {config}", stdin=cfg)
    r2.cmd_raises(f"vtysh -f {config}")

    def _complete():
        return json.loads(r2.vtysh_cmd("show bgp router json"))["grComplete"]

    def _blue():
        return json.loads(r2.vtysh_cmd("show bgp vrfs vrf-blue json"))["vrf-blue"]

    sync = functools.partial(_zebra_sync, r2, "vrf-blue")
    if case == "ipv4-only":
        # All supported families have timers, even without an EVPN peer.
        result, _ = topotest.run_and_expect(sync, {1: True, 2: True}, count=30, wait=1)
        assert result, "r2: peerless VRF waited for an IPv4-only default instance"
        assert _zebra_sync(r2, "default")[1] is False
        assert not _complete()
        return

    result, _ = topotest.run_and_expect(sync, {1: False, 2: False}, count=30, wait=1)
    assert result and _blue()["grRouteSyncPending"]
    assert _zebra_sync(r2, "default")[3] is False
    if case == "vrf-down":
        r2.cmd_raises("ip link del vrf-blue")
        result, _ = topotest.run_and_expect(
            lambda: _blue()["vrfId"], -1, count=30, wait=1
        )
        assert result, "r2: configured BGP instance did not go down"
        assert not _blue()["grRouteSyncPending"]
        assert not _complete()

    r1.vtysh_cmd("""
        configure terminal
        router bgp 65001
         no neighbor 192.0.2.2 shutdown
        """)
    result, _ = topotest.run_and_expect(
        lambda: _zebra_sync(r2, "default").get(3), True, count=60, wait=1
    )
    assert result, "r2: EVPN did not complete"

    if case == "reconnect":
        # Only the tenant's IPv4 EOR is outstanding when zebra restarts.
        r1.vtysh_cmd("""
            configure terminal
            router bgp 65001
             no neighbor 10.0.0.2 graceful-restart-disable
             bgp graceful-restart disable-eor
             no neighbor 10.0.0.2 shutdown
            """)
        try:
            result, _ = topotest.run_and_expect(
                sync, {1: False, 2: True}, count=60, wait=1
            )
            assert result and not _complete()
            neighbor = json.loads(
                r2.vtysh_cmd("show bgp vrf vrf-blue neighbors 10.0.0.1 json")
            )["10.0.0.1"]
            assert neighbor["bgpState"] == "Established"
            gr = neighbor["gracefulRestartInfo"]["ipv4Unicast"]
            assert not gr["endOfRibStatus"]["endOfRibRecv"]
            kill_router_daemons(tgen, "r2", ["zebra"], save_config=False)
            _start_gr_daemon(tgen, "zebra")
            result, _ = topotest.run_and_expect(sync, {1: False}, count=30, wait=1)
            assert result, "r2: new zebra did not receive just the outstanding IPv4 AFI"
        finally:
            r1.vtysh_cmd("""
                configure terminal
                router bgp 65001
                 no bgp graceful-restart disable-eor
                end
                clear bgp 10.0.0.2
                """)
        result, _ = topotest.run_and_expect(sync, {1: True}, count=60, wait=1)
        assert result, "r2: new zebra did not complete vrf-blue IPv4"

    result, _ = topotest.run_and_expect(_complete, True, count=60, wait=1)
    assert result, "r2: graceful restart did not complete"
    if case == "vrf-down":

        def _received():
            routes = json.loads(
                r1.vtysh_cmd("show bgp ipv4 unicast 198.18.2.2/32 json")
            )
            return bool(routes.get("paths"))

        result, _ = topotest.run_and_expect(_received, True, count=60, wait=1)
        assert result, "r2: UPDATE still held after vrf-blue went down"

        # A peerless wait should never synthesize a SAFI_UNREACH update.
        with open(bgp_log, errors="replace") as log:
            log.seek(offset)
            messages = log.read()
        assert "VRF vrf-blue: Route sync waits for EVPN" in messages
        assert not re.search(
            r"bgp_zebra_update: VRF vrf-blue afi: \d+ safi: UNREACH", messages
        )


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
