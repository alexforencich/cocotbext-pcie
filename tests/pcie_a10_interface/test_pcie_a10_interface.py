#!/usr/bin/env python
"""

Copyright (c) 2021-2025 Alex Forencich

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
THE SOFTWARE.

"""

# Loopback test for the Arria 10 Avalon-ST interface model:
# A10PcieSource (Hard IP RX driver) -> wires -> A10PcieSink (Hard IP TX monitor)
#
# Expected bus layouts are written out here from the Arria 10 alignment rule,
# independently of the helper functions in interface.py.

import itertools
import logging
import os
import random
import sys

import pytest

import cocotb
from cocotb.clock import Clock
from cocotb.triggers import RisingEdge, with_timeout
from cocotb_tools.runner import get_runner

from cocotbext.pcie.intel.a10 import A10RxBus, A10TxBus, A10PcieFrame, A10PcieSource, A10PcieSink
from cocotbext.pcie.intel.a10.interface import a10_payload_offset, a10_pad_index, a10_bus_dword_count
from cocotbext.pcie.core.tlp import Tlp, TlpType
from cocotbext.pcie.core.utils import PcieId


# (header DWs, addr[2]) -> bus DW position of the first payload DW
EXPECTED_OFFSET = {
    (3, 0): 4,
    (3, 1): 3,
    (4, 0): 4,
    (4, 1): 5,
}

PAYLOAD_LENGTHS = [1, 2, 3, 4, 5, 7, 8, 9, 15, 16, 17, 32, 64, 128, 1024]


class TB:
    def __init__(self, dut, ready_latency=3):
        self.dut = dut

        self.log = logging.getLogger("cocotb.tb")
        self.log.setLevel(logging.DEBUG)

        cocotb.start_soon(Clock(dut.clk, 4, unit="ns").start())

        self.source = A10PcieSource(A10RxBus.from_prefix(dut, "rx_st"), dut.clk, dut.rst,
            ready_latency=ready_latency)
        self.sink = A10PcieSink(A10TxBus.from_prefix(dut, "tx_st"), dut.clk, dut.rst,
            ready_latency=ready_latency)

        # raw bus monitor: per TLP, (bar at sop, beat count, empty at eop)
        self.raw = []
        cocotb.start_soon(self._run_monitor())

    def set_idle_generator(self, generator=None):
        if generator:
            self.source.set_pause_generator(generator())

    def set_backpressure_generator(self, generator=None):
        if generator:
            self.sink.set_pause_generator(generator())

    async def reset(self):
        self.dut.rst.setimmediatevalue(0)
        await RisingEdge(self.dut.clk)
        await RisingEdge(self.dut.clk)
        self.dut.rst.value = 1
        await RisingEdge(self.dut.clk)
        await RisingEdge(self.dut.clk)
        self.dut.rst.value = 0
        await RisingEdge(self.dut.clk)
        await RisingEdge(self.dut.clk)

    async def _run_monitor(self):
        bar = None
        beats = 0
        while True:
            await RisingEdge(self.dut.clk)
            if not int(self.dut.tx_st_valid.value):
                continue
            # the source only asserts valid in ready cycles, so every valid beat is a transfer
            if int(self.dut.tx_st_sop.value) & 1:
                bar = int(self.dut.rx_st_bar.value)
                beats = 0
            beats += 1
            if int(self.dut.tx_st_eop.value) & 1:
                self.raw.append((bar, beats, int(self.dut.tx_st_empty.value)))


def make_tlp(kind, length, a2):
    """Build a TLP of the given kind with `length` payload DWs and address bit 2 = a2"""
    data = bytearray(random.randrange(256) for _ in range(length*4))
    tlp = Tlp()

    if kind == "mwr32":
        tlp.fmt_type = TlpType.MEM_WRITE
        tlp.set_addr_be_data(0x1000_0000 + 0x40 + a2*4, data)
    elif kind == "mwr64":
        tlp.fmt_type = TlpType.MEM_WRITE_64
        tlp.set_addr_be_data(0x12_3400_0000 + 0x40 + a2*4, data)
    elif kind == "cpld":
        tlp.fmt_type = TlpType.CPL_DATA
        tlp.completer_id = PcieId(0, 0, 0)
        tlp.requester_id = PcieId(1, 0, 0)
        tlp.tag = 5
        tlp.lower_address = 0x40 | (a2 << 2)
        tlp.byte_count = length*4
        tlp.set_data(data)
    elif kind == "mrd32":
        tlp.fmt_type = TlpType.MEM_READ
        tlp.set_addr_be(0x1000_0000 + a2*4, length*4)
    elif kind == "mrd64":
        tlp.fmt_type = TlpType.MEM_READ_64
        tlp.set_addr_be(0x12_3400_0000 + a2*4, length*4)
    elif kind == "cpl":
        tlp.fmt_type = TlpType.CPL
        tlp.completer_id = PcieId(0, 0, 0)
        tlp.requester_id = PcieId(1, 0, 0)
        tlp.lower_address = a2 << 2
        tlp.byte_count = 4
    else:
        raise ValueError(kind)

    if length >= 1024 and tlp.has_data():
        assert tlp.length == 1024 or tlp.length == 0

    return tlp


def expected_layout(tlp):
    """(bus DW count, payload offset or None, pad index or None) from the Arria 10 rule"""
    hdr_dw = tlp.get_header_size_dw()
    if not tlp.has_data():
        return hdr_dw, None, None
    if tlp.fmt_type == TlpType.CPL_DATA:
        a2 = (tlp.lower_address >> 2) & 1
    else:
        a2 = (tlp.address >> 2) & 1
    offset = EXPECTED_OFFSET[(hdr_dw, a2)]
    pad = offset - 1 if offset > hdr_dw else None
    return offset + tlp.get_payload_size_dw(), offset, pad


def tlp_list():
    tlps = []
    for kind in ["mwr32", "mwr64", "cpld"]:
        for a2 in [0, 1]:
            for length in PAYLOAD_LENGTHS:
                tlps.append(make_tlp(kind, length, a2))
    for kind in ["mrd32", "mrd64", "cpl"]:
        for a2 in [0, 1]:
            tlps.append(make_tlp(kind, 4, a2))
    return tlps


@cocotb.test()
async def test_alignment_rule(dut):
    """a10_payload_offset / pad / frame packing against the 4-row table and completion cases"""

    for kind in ["mwr32", "mwr64", "cpld", "mrd32", "mrd64", "cpl"]:
        for a2 in [0, 1]:
            for length in [1, 2, 3, 8, 9]:
                tlp = make_tlp(kind, length, a2)
                count, offset, pad = expected_layout(tlp)

                hdr = A10PcieFrame(tlp).data[:4]
                assert a10_payload_offset(hdr) == offset, (kind, a2, length)
                assert a10_pad_index(hdr) == pad, (kind, a2, length)
                assert a10_bus_dword_count(hdr) == count, (kind, a2, length)

                frame = A10PcieFrame(tlp)
                assert len(frame.data) == count
                if pad is not None:
                    assert frame.data[pad] == 0
                if offset is not None:
                    payload = tlp.get_data()
                    assert frame.data[offset] == int.from_bytes(payload[0:4], 'little')
                assert frame.to_tlp() == tlp
                assert frame.check_parity()


def cycle_pause():
    return itertools.cycle([1, 1, 1, 0])


def cycle_pause_3():
    # period coprime with cycle_pause, so source and sink pauses can't lock in phase
    return itertools.cycle([1, 0, 0])


@cocotb.test()
@cocotb.parametrize(
    ("ready_latency", [2, 3]),
    (("idle_inserter", "backpressure_inserter"),
        [(None, None), (None, cycle_pause), (cycle_pause_3, None), (cycle_pause_3, cycle_pause)]),
)
async def run_test_loopback(dut, ready_latency=3, idle_inserter=None, backpressure_inserter=None):

    tb = TB(dut, ready_latency)

    # the Arria 10 RX side may drop valid mid-TLP; the TX check would flag that
    tb.sink.check_valid_gaps = idle_inserter is None

    await tb.reset()

    tb.set_idle_generator(idle_inserter)
    tb.set_backpressure_generator(backpressure_inserter)

    tlps = tlp_list()
    bars = []

    for tlp in tlps:
        frame = A10PcieFrame(tlp)
        frame.bar = 1 << random.randrange(6)
        bars.append(frame.bar)
        await tb.source.send(frame)

    for tlp, bar in zip(tlps, bars):
        rx_frame = await with_timeout(tb.sink.recv(), 200, 'us')
        count, offset, pad = expected_layout(tlp)

        assert len(rx_frame.data) == count
        assert rx_frame.to_tlp() == tlp
        assert rx_frame.check_parity()
        assert rx_frame == A10PcieFrame(tlp)

    assert tb.sink.empty()

    await RisingEdge(dut.clk)
    await RisingEdge(dut.clk)

    assert len(tb.raw) == len(tlps)
    for tlp, bar, (raw_bar, beats, empty) in zip(tlps, bars, tb.raw):
        count, offset, pad = expected_layout(tlp)
        last = count - (beats-1)*8
        assert beats == (count + 7) // 8
        assert 1 <= last <= 8
        # empty counts whole unused qwords; an odd DW count leaves half a qword in use
        assert empty == (8 - ((last + 1) // 2) * 2) // 2, (tlp, last, empty)
        assert raw_bar == bar

    await RisingEdge(dut.clk)
    await RisingEdge(dut.clk)


@cocotb.test(expect_error=AssertionError)
async def test_valid_gap_detected(dut):
    """The TX monitor must flag valid dropping mid-TLP in a ready cycle"""

    tb = TB(dut, 3)
    await tb.reset()

    tb.source.set_pause_generator(itertools.cycle([0, 0, 1]))

    await tb.source.send(A10PcieFrame(make_tlp("mwr64", 64, 0)))

    for _ in range(100):
        await RisingEdge(dut.clk)


# cocotb-test

tests_dir = os.path.dirname(__file__)


@pytest.mark.parametrize("sop_width", [1, 2])
def test_pcie_a10_interface(request, sop_width):
    dut = "test_pcie_a10_interface"
    module = os.path.splitext(os.path.basename(__file__))[0]
    toplevel = dut

    sources = [
        os.path.join(tests_dir, f"{dut}.v"),
    ]

    parameters = {}

    parameters['SOP_WIDTH'] = sop_width

    extra_env = {f'PARAM_{k}': str(v) for k, v in parameters.items()}

    sim_build = os.path.join(tests_dir, "sim_build",
        request.node.name.replace('[', '-').replace(']', ''))

    timescale = ("1ns", "1ps")
    sim = os.getenv("SIM", "icarus")
    waves = bool(int(os.getenv("WAVES", 0)))

    sys.path.append(tests_dir)

    runner = get_runner(sim)
    runner.build(
        sources=sources,
        hdl_toplevel=toplevel,
        parameters=parameters,
        always=True,
        build_dir=sim_build,
        timescale=timescale,
        waves=waves,
    )
    runner.test(
        hdl_toplevel=toplevel,
        test_module=module,
        parameters=parameters,
        extra_env=extra_env,
        build_dir=sim_build,
        timescale=timescale,
        waves=waves,
    )
