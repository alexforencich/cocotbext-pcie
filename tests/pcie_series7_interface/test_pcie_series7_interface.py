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

# Loopback tests for the Xilinx 7 Series PCIe AXI4-Stream interface model:
#   Series7RxSource (Hard IP RX driver) -> wires -> Series7RxSink (user side)
#   Series7TxSource (user side)         -> wires -> Series7TxSink (Hard IP TX monitor)
#
# Bus layouts are checked against a raw-bus decoder written here from the
# rules in the pcie_7x IP source (axi_basic_rx_null_gen, axi_basic_rx_pipeline,
# PIO example), independently of the parser in interface.py.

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

from cocotbext.pcie.xilinx.series7 import Series7RxBus, Series7TxBus, Series7PcieFrame
from cocotbext.pcie.xilinx.series7 import Series7RxSource, Series7RxSink, Series7TxSource, Series7TxSink
from cocotbext.pcie.core.tlp import Tlp, TlpType
from cocotbext.pcie.core.utils import PcieId


PAYLOAD_LENGTHS = [1, 2, 3, 4, 5, 6, 7, 8, 9, 15, 16, 17, 32, 64, 256]


class TB:
    def __init__(self, dut, straddle=True, mid_start=0.0, tx_source=True):
        self.dut = dut

        self.log = logging.getLogger("cocotb.tb")
        self.log.setLevel(logging.DEBUG)

        cocotb.start_soon(Clock(dut.clk, 4, unit="ns").start())

        self.rx_source = Series7RxSource(Series7RxBus.from_prefix(dut, "rx_in"), dut.clk, dut.rst,
            straddle=straddle, mid_start=mid_start)
        self.rx_sink = Series7RxSink(Series7RxBus.from_prefix(dut, "rx_out"), dut.clk, dut.rst)
        if tx_source:
            self.tx_source = Series7TxSource(Series7TxBus.from_prefix(dut, "tx_in"), dut.clk, dut.rst)
        else:
            self.tx_source = None
            for sig in ["tdata", "tkeep", "tlast", "tvalid", "tuser"]:
                getattr(dut, f"tx_in_{sig}").setimmediatevalue(0)
        self.tx_sink = Series7TxSink(Series7TxBus.from_prefix(dut, "tx_out"), dut.clk, dut.rst)

        self.width = len(dut.rx_in_tdata)
        self.lanes = self.width // 32

        # raw RX decoder results
        self.raw_rx = []
        self.straddle_count = 0
        self.mid_start_count = 0
        # raw TX decoder results: (beats, tkeep of last beat)
        self.raw_tx = []

        cocotb.start_soon(self._run_rx_monitor())
        cocotb.start_soon(self._run_tx_monitor())

    def set_idle_generator(self, generator=None):
        if generator:
            self.rx_source.set_pause_generator(generator())
            if self.tx_source is not None:
                self.tx_source.set_pause_generator(generator())

    def set_backpressure_generator(self, generator=None):
        if generator:
            self.rx_sink.set_pause_generator(generator())
            self.tx_sink.set_pause_generator(generator())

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

    async def _run_rx_monitor(self):
        # Decode m_axis_rx from tuser alone, using the Hard IP's own rules:
        # straddle_sof = tuser[14:13] == 2'b11 (header DW0 at tdata[95:64]),
        # is_eof[3:2] = DW index of the last DW, 64-bit: tlast/tkeep 0x0f/0xff.
        cur = None
        while True:
            await RisingEdge(self.dut.clk)
            if not (int(self.dut.rx_out_tvalid.value) and int(self.dut.rx_out_tready.value)):
                continue
            data = int(self.dut.rx_out_tdata.value)
            tuser = int(self.dut.rx_out_tuser.value)
            dws = [(data >> 32*k) & 0xffffffff for k in range(self.lanes)]
            sof = (tuser >> 14) & 1
            sof_mid = sof and (tuser >> 13) & 1
            eof = (tuser >> 21) & 1
            eof_dw = (tuser >> 19) & 0x3

            if self.lanes == 2:
                assert not sof_mid
                assert int(self.dut.rx_out_tlast.value) == eof
                if eof:
                    assert int(self.dut.rx_out_tkeep.value) == (0xff if eof_dw else 0x0f)
            else:
                assert int(self.dut.rx_out_tlast.value) == 0
                assert int(self.dut.rx_out_tkeep.value) == 0xffff
            assert (tuser >> 17) & 0x3 == 0x3 or not eof
            # ecrc_err only accompanies an EOF
            assert eof or not tuser & 1
            assert (tuser >> 10) & 0x7 == 0

            closed = False
            if cur is not None:
                if eof:
                    cur.extend(dws[:eof_dw+1])
                    self.raw_rx.append(cur)
                    cur = None
                    closed = True
                    if sof:
                        # straddle: previous TLP ends at DW0/1, next starts at DW2
                        assert sof_mid and eof_dw <= 1
                        self.straddle_count += 1
                else:
                    assert not sof
                    cur.extend(dws)
            else:
                assert sof, "data outside of a TLP"

            if sof and cur is None:
                start = 2 if sof_mid else 0
                if sof_mid and not closed:
                    self.mid_start_count += 1
                if eof and not closed:
                    # whole TLP in this beat
                    assert eof_dw >= start
                    self.raw_rx.append(list(dws[start:eof_dw+1]))
                else:
                    cur = list(dws[start:])

    async def _run_tx_monitor(self):
        beats = 0
        self.tx_ready_drop_in_tlp = 0
        while True:
            await RisingEdge(self.dut.clk)
            if beats and not int(self.dut.tx_out_tready.value):
                self.tx_ready_drop_in_tlp += 1
            if not (int(self.dut.tx_out_tvalid.value) and int(self.dut.tx_out_tready.value)):
                continue
            beats += 1
            if int(self.dut.tx_out_tlast.value):
                self.raw_tx.append((beats, int(self.dut.tx_out_tkeep.value)))
                beats = 0


def make_tlp(kind, length, a2=0):
    """TLP of the given kind with length payload DWs and address bit 2 = a2"""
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
        tlp.tag = random.randrange(32)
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

    return tlp


def tlp_list():
    tlps = []
    for kind in ["mwr32", "mwr64", "cpld"]:
        for a2 in [0, 1]:
            for length in PAYLOAD_LENGTHS:
                tlps.append(make_tlp(kind, length, a2))
    for kind in ["mrd32", "mrd64", "cpl"]:
        for a2 in [0, 1]:
            tlps.append(make_tlp(kind, 4, a2))
    # mix short and long TLPs so every end position meets every start position
    random.shuffle(tlps)
    return tlps


def expected_dws(tlp):
    """Bus DWs of a TLP: big-endian DWs of the header bytes, then of the payload bytes"""
    buf = tlp.pack_header() + tlp.get_data()
    return [int.from_bytes(buf[k:k+4], 'big') for k in range(0, len(buf), 4)]


@cocotb.test()
async def test_frame_layout(dut):
    """Frame packing: header DWs as 32-bit values, payload byte 0 in bits [31:24]"""

    for kind in ["mwr32", "mwr64", "cpld", "mrd32", "mrd64", "cpl"]:
        for length in [1, 2, 3, 8, 9]:
            tlp = make_tlp(kind, length)
            frame = Series7PcieFrame(tlp)
            hdr_dw = tlp.get_header_size_dw()

            # DW0: fmt/type in [31:24], length in [9:0]
            fmt, typ = tlp.fmt_type.value
            assert (frame.data[0] >> 24) & 0xff == (int(fmt) << 5) | typ
            if tlp.has_data():
                assert frame.data[0] & 0x3ff == length
                payload = tlp.get_data()
                assert len(frame.data) == hdr_dw + length
                # no pad: payload follows the header directly, byte 0 in [31:24]
                assert frame.data[hdr_dw] >> 24 == payload[0]
                assert frame.data[hdr_dw] & 0xff == payload[3]
            else:
                assert len(frame.data) == hdr_dw
            assert frame.data == expected_dws(tlp)
            assert frame.to_tlp() == tlp


def cycle_pause():
    return itertools.cycle([1, 1, 1, 0])


def cycle_pause_3():
    # period coprime with cycle_pause, so source and sink pauses can't lock in phase
    return itertools.cycle([1, 0, 0])


@cocotb.test()
@cocotb.parametrize(
    (("straddle", "mid_start"), [(True, 0.0), (False, 0.0), (True, 0.3)]),
    (("idle_inserter", "backpressure_inserter"),
        [(None, None), (None, cycle_pause), (cycle_pause_3, None), (cycle_pause_3, cycle_pause)]),
)
async def run_test_rx(dut, straddle=True, mid_start=0.0, idle_inserter=None, backpressure_inserter=None):

    tb = TB(dut, straddle=straddle, mid_start=mid_start)
    await tb.reset()

    tb.set_idle_generator(idle_inserter)
    tb.set_backpressure_generator(backpressure_inserter)

    tlps = tlp_list()
    frames = []

    for tlp in tlps:
        frame = Series7PcieFrame(tlp)
        frame.bar_hit = 1 << random.randrange(7)
        frame.err_fwd = int(random.random() < 0.1)
        frame.ecrc_err = int(random.random() < 0.1)
        frames.append(frame)
        await tb.rx_source.send(frame)

    for tlp, frame in zip(tlps, frames):
        rx_frame = await with_timeout(tb.rx_sink.recv(), 200, 'us')
        assert rx_frame.data == expected_dws(tlp)
        assert rx_frame.to_tlp() == tlp
        assert rx_frame.bar_hit == frame.bar_hit
        assert rx_frame.err_fwd == frame.err_fwd
        assert rx_frame.ecrc_err == frame.ecrc_err

    assert tb.rx_sink.empty()

    for _ in range(4):
        await RisingEdge(dut.clk)

    # independent raw decode
    assert len(tb.raw_rx) == len(tlps)
    for tlp, raw in zip(tlps, tb.raw_rx):
        assert raw == expected_dws(tlp)

    tb.log.info("straddled beats: %d, mid-beat starts: %d", tb.straddle_count, tb.mid_start_count)

    if tb.lanes == 2 or not straddle:
        assert tb.straddle_count == 0
    elif idle_inserter is None:
        assert tb.straddle_count > 0
    if tb.lanes == 2 or not mid_start:
        assert tb.mid_start_count == 0
    else:
        assert tb.mid_start_count > 0


@cocotb.test()
@cocotb.parametrize(
    (("idle_inserter", "backpressure_inserter"),
        [(None, None), (None, cycle_pause), (cycle_pause_3, None), (cycle_pause_3, cycle_pause)]),
)
async def run_test_tx(dut, idle_inserter=None, backpressure_inserter=None):

    tb = TB(dut)
    await tb.reset()

    tb.set_idle_generator(idle_inserter)
    tb.set_backpressure_generator(backpressure_inserter)

    tlps = tlp_list()
    frames = []

    for tlp in tlps:
        frame = Series7PcieFrame(tlp)
        frame.err_fwd = int(random.random() < 0.1)
        frame.ecrc_gen = int(random.random() < 0.1)
        frames.append(frame)
        await tb.tx_source.send(frame)

    for tlp, frame in zip(tlps, frames):
        tx_frame = await with_timeout(tb.tx_sink.recv(), 200, 'us')
        assert tx_frame.data == expected_dws(tlp)
        assert tx_frame.to_tlp() == tlp
        assert tx_frame.err_fwd == frame.err_fwd
        assert tx_frame.ecrc_gen == frame.ecrc_gen

    assert tb.tx_sink.empty()

    for _ in range(4):
        await RisingEdge(dut.clk)

    # the Hard IP only throttles between TLPs
    assert tb.tx_ready_drop_in_tlp == 0

    # every TLP starts at DW0; tkeep on the last beat covers DW0..n-1
    assert len(tb.raw_tx) == len(tlps)
    for tlp, (beats, tkeep) in zip(tlps, tb.raw_tx):
        count = len(expected_dws(tlp))
        assert beats == (count + tb.lanes - 1) // tb.lanes
        last = count - (beats-1)*tb.lanes
        assert tkeep == (1 << 4*last) - 1


@cocotb.test()
async def test_tx_discontinue(dut):
    """A TLP with src_dsc on its last beat is discarded by the TX monitor"""

    tb = TB(dut)
    await tb.reset()

    good = make_tlp("mwr32", 8)
    bad = Series7PcieFrame(make_tlp("mwr64", 16))
    bad.discontinue = 1

    await tb.tx_source.send(bad)
    await tb.tx_source.send(good)

    rx_frame = await with_timeout(tb.tx_sink.recv(), 10, 'us')
    assert rx_frame.to_tlp() == good
    assert tb.tx_sink.discontinue_count == 1


@cocotb.test()
async def test_tx_str_gap_dropped(dut):
    """A streamed (str) TLP with a tvalid gap is dropped; without str it is kept"""

    tb = TB(dut)
    await tb.reset()

    tb.tx_source.set_pause_generator(itertools.cycle([0, 0, 1]))

    streamed = Series7PcieFrame(make_tlp("mwr64", 64))
    streamed.str = 1
    plain = make_tlp("mwr64", 64)

    await tb.tx_source.send(streamed)
    await tb.tx_source.send(plain)

    rx_frame = await with_timeout(tb.tx_sink.recv(), 10, 'us')
    assert rx_frame.to_tlp() == plain
    assert tb.tx_sink.err_drop_count == 1


@cocotb.test()
async def test_tx_err_fwd_any_beat(dut):
    """tx_err_fwd on a beat other than the first still marks the TLP"""

    tb = TB(dut, tx_source=False)
    await tb.reset()

    # drive the bus by hand: 4-beat TLP with err_fwd only on beat 2
    tlp = make_tlp("mwr32", 4*tb.lanes - 3)
    dws = expected_dws(tlp)
    beats = [dws[k:k+tb.lanes] for k in range(0, len(dws), tb.lanes)]

    for k, beat in enumerate(beats):
        dut.tx_in_tdata.value = sum(d << 32*i for i, d in enumerate(beat))
        dut.tx_in_tkeep.value = (1 << 4*len(beat)) - 1
        dut.tx_in_tlast.value = int(k == len(beats)-1)
        dut.tx_in_tuser.value = 0x2 if k == 1 else 0
        dut.tx_in_tvalid.value = 1
        while True:
            # tready only changes after a clock edge: its value now is the
            # value at the next edge
            ready = int(dut.tx_in_tready.value)
            await RisingEdge(dut.clk)
            if ready:
                break
    dut.tx_in_tvalid.value = 0

    rx_frame = await with_timeout(tb.tx_sink.recv(), 10, 'us')
    assert rx_frame.data == dws
    assert rx_frame.err_fwd == 1


@cocotb.test(expect_error=AssertionError)
async def test_tx_valid_gap_detected(dut):
    """With check_valid_gaps, the TX monitor flags tvalid dropping mid-TLP"""

    tb = TB(dut)
    tb.tx_sink.check_valid_gaps = True
    await tb.reset()

    tb.tx_source.set_pause_generator(itertools.cycle([0, 0, 1]))

    await tb.tx_source.send(Series7PcieFrame(make_tlp("mwr64", 64)))

    for _ in range(100):
        await RisingEdge(dut.clk)


# cocotb-test

tests_dir = os.path.dirname(__file__)


@pytest.mark.parametrize("data_width", [64, 128])
def test_pcie_series7_interface(request, data_width):
    dut = "test_pcie_series7_interface"
    module = os.path.splitext(os.path.basename(__file__))[0]
    toplevel = dut

    sources = [
        os.path.join(tests_dir, f"{dut}.v"),
    ]

    parameters = {}

    parameters['DATA_WIDTH'] = data_width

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
