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

# Xilinx 7 Series PCIe (Gen2) device model test: RootComplex <-> model, with
# the testbench standing in for the user logic on m_axis_rx / s_axis_tx.

import itertools
import logging
import mmap
import os
import sys

import pytest

import cocotb
from cocotb.queue import Queue
from cocotb.triggers import RisingEdge, FallingEdge, Timer, Event, First
from cocotb_tools.runner import get_runner

from cocotbext.pcie.core import RootComplex
from cocotbext.pcie.core.tlp import Tlp, TlpType, CplStatus
from cocotbext.pcie.core.utils import PcieId
from cocotbext.pcie.xilinx.series7 import Series7PcieDevice, Series7PcieFrame
from cocotbext.pcie.xilinx.series7 import Series7RxBus, Series7TxBus, Series7RxSink, Series7TxSource


class TB:
    def __init__(self, dut, msix=False, cfg_gnt_delay=0, rx_np_req_mode=False):
        self.dut = dut

        self.log = logging.getLogger("cocotb.tb")
        self.log.setLevel(logging.DEBUG)

        # PCIe
        self.rc = RootComplex()

        mid_start = float(os.getenv("MID_START", "0"))

        sigs = {}
        for name in [
                "sys_clk", "sys_rst_n", "user_clk_out", "user_reset_out", "user_lnk_up", "user_app_rdy",
                "rx_np_ok", "rx_np_req",
                "tx_buf_av", "tx_err_drop", "tx_cfg_req", "tx_cfg_gnt",
                "fc_ph", "fc_pd", "fc_nph", "fc_npd", "fc_cplh", "fc_cpld", "fc_sel",
                "cfg_mgmt_do", "cfg_mgmt_rd_wr_done", "cfg_mgmt_di", "cfg_mgmt_byte_en", "cfg_mgmt_dwaddr",
                "cfg_mgmt_wr_en", "cfg_mgmt_rd_en", "cfg_mgmt_wr_readonly", "cfg_mgmt_wr_rw1c_as_rw",
                "cfg_err_ecrc", "cfg_err_ur", "cfg_err_cpl_timeout", "cfg_err_cpl_unexpect", "cfg_err_cpl_abort",
                "cfg_err_posted", "cfg_err_cor", "cfg_err_atomic_egress_blocked", "cfg_err_internal_cor",
                "cfg_err_malformed", "cfg_err_mc_blocked", "cfg_err_poisoned", "cfg_err_norecovery",
                "cfg_err_tlp_cpl_header", "cfg_err_cpl_rdy", "cfg_err_locked", "cfg_err_acs", "cfg_err_internal_uncor",
                "cfg_interrupt", "cfg_interrupt_rdy", "cfg_interrupt_assert", "cfg_interrupt_di", "cfg_interrupt_do",
                "cfg_interrupt_mmenable", "cfg_interrupt_msienable", "cfg_interrupt_msixenable",
                "cfg_interrupt_msixfm", "cfg_interrupt_stat", "cfg_pciecap_interrupt_msgnum",
                "cfg_status", "cfg_command", "cfg_dstatus", "cfg_dcommand", "cfg_lstatus", "cfg_lcommand",
                "cfg_dcommand2", "cfg_bus_number", "cfg_device_number", "cfg_function_number",
                "cfg_pcie_link_state", "cfg_pmcsr_pme_en", "cfg_pmcsr_powerstate", "cfg_pmcsr_pme_status",
                "cfg_received_func_lvl_rst", "cfg_to_turnoff", "cfg_turnoff_ok", "cfg_trn_pending",
                "cfg_bridge_serr_en", "cfg_vc_tcvc_map", "cfg_msg_received", "cfg_msg_data",
                "pl_sel_lnk_rate", "pl_sel_lnk_width", "pl_ltssm_state", "pl_lane_reversal_mode",
                "pl_phy_lnk_up", "pl_tx_pm_state", "pl_rx_pm_state", "pl_link_upcfg_cap", "pl_link_gen2_cap",
                "pl_link_partner_gen2_supported", "pl_initial_link_width", "pl_directed_change_done",
                "pl_received_hot_rst"]:
            sigs[name] = getattr(dut, name)

        self.dev = Series7PcieDevice(
            # configuration options
            max_payload_size=256,
            enable_extended_tag=False,

            msi_enable=True,
            msi_count=32,
            msix_enable=msix,
            msix_table_size=63,
            msix_table_bir=4,
            msix_table_offset=0x00000000,
            msix_pba_bir=4,
            msix_pba_offset=0x00008000,

            rx_straddle=True,
            rx_mid_start=mid_start,
            rx_np_req_mode=rx_np_req_mode,

            # signals
            rx_bus=Series7RxBus.from_prefix(dut, "m_axis_rx"),
            tx_bus=Series7TxBus.from_prefix(dut, "s_axis_tx"),
            **sigs
        )

        self.dev.log.setLevel(logging.DEBUG)

        # user-side inputs
        dut.sys_clk.setimmediatevalue(0)
        dut.sys_rst_n.setimmediatevalue(0)
        dut.rx_np_ok.setimmediatevalue(1)
        dut.rx_np_req.setimmediatevalue(1)
        dut.tx_cfg_gnt.setimmediatevalue(1 if cfg_gnt_delay == 0 else 0)
        dut.fc_sel.setimmediatevalue(4)
        dut.cfg_mgmt_di.setimmediatevalue(0)
        dut.cfg_mgmt_byte_en.setimmediatevalue(0)
        dut.cfg_mgmt_dwaddr.setimmediatevalue(0)
        dut.cfg_mgmt_wr_en.setimmediatevalue(0)
        dut.cfg_mgmt_rd_en.setimmediatevalue(0)
        dut.cfg_mgmt_wr_readonly.setimmediatevalue(0)
        dut.cfg_mgmt_wr_rw1c_as_rw.setimmediatevalue(0)
        for name in ["ecrc", "ur", "cpl_timeout", "cpl_unexpect", "cpl_abort", "posted", "cor",
                "atomic_egress_blocked", "internal_cor", "malformed", "mc_blocked", "poisoned",
                "norecovery", "tlp_cpl_header", "locked", "acs", "internal_uncor"]:
            getattr(dut, f"cfg_err_{name}").setimmediatevalue(0)
        dut.cfg_interrupt.setimmediatevalue(0)
        dut.cfg_interrupt_assert.setimmediatevalue(0)
        dut.cfg_interrupt_di.setimmediatevalue(0)
        dut.cfg_interrupt_stat.setimmediatevalue(0)
        dut.cfg_pciecap_interrupt_msgnum.setimmediatevalue(0)
        dut.cfg_turnoff_ok.setimmediatevalue(0)
        dut.cfg_trn_pending.setimmediatevalue(0)

        self.rc.make_port().connect(self.dev)

        # user logic
        self.rx_sink = Series7RxSink(Series7RxBus.from_prefix(dut, "m_axis_rx"), dut.user_clk_out, dut.user_reset_out)
        self.tx_source = Series7TxSource(Series7TxBus.from_prefix(dut, "s_axis_tx"), dut.user_clk_out, dut.user_reset_out)

        self.regions = [None]*6
        self.regions[0] = mmap.mmap(-1, 1024*1024)
        self.regions[1] = mmap.mmap(-1, 1024*1024)
        self.regions[3] = mmap.mmap(-1, 1024)
        self.regions[4] = mmap.mmap(-1, 1024*64)

        self.current_tag = 0
        self.tag_count = 32
        self.tag_active = [False]*256
        self.tag_release = Event()

        self.rx_cpl_queues = [Queue() for k in range(256)]
        self.rx_cpl_sync = [Event() for k in range(256)]

        # requests seen by the user logic, in arrival order
        self.req_log = []
        # bar_hit values seen per BAR region
        self.bar_hit_log = {}

        # raw bus statistics
        self.straddle_count = 0
        self.mid_start_count = 0

        self.dev.functions[0].configure_bar(0, len(self.regions[0]))
        self.dev.functions[0].configure_bar(1, len(self.regions[1]), True, True)
        self.dev.functions[0].configure_bar(3, len(self.regions[3]), False, False, True)
        self.dev.functions[0].configure_bar(4, len(self.regions[4]))

        cocotb.start_soon(self._run_rx())
        cocotb.start_soon(self._run_rx_stats())
        cocotb.start_soon(self._run_sys_reset())
        if cfg_gnt_delay:
            cocotb.start_soon(self._run_cfg_gnt(cfg_gnt_delay))

    async def _run_sys_reset(self):
        await Timer(50, 'ns')
        self.dut.sys_rst_n.value = 1

    async def _run_cfg_gnt(self, delay):
        # grant tx_cfg_req after a delay, as user logic finishing a TLP would
        clock_edge_event = RisingEdge(self.dut.user_clk_out)
        while True:
            await clock_edge_event
            if int(self.dut.tx_cfg_req.value):
                for _ in range(delay):
                    await clock_edge_event
                self.dut.tx_cfg_gnt.value = 1
                await clock_edge_event
                self.dut.tx_cfg_gnt.value = 0

    async def _run_rx_stats(self):
        clock_edge_event = RisingEdge(self.dut.user_clk_out)
        while True:
            await clock_edge_event
            if int(self.dut.m_axis_rx_tvalid.value) and int(self.dut.m_axis_rx_tready.value):
                tuser = int(self.dut.m_axis_rx_tuser.value)
                sof = (tuser >> 14) & 1
                sof_mid = (tuser >> 13) & 1
                eof = (tuser >> 21) & 1
                if sof and sof_mid:
                    if eof:
                        self.straddle_count += 1
                    else:
                        self.mid_start_count += 1

    def set_idle_generator(self, generator=None):
        if generator:
            self.dev.rx_source.set_pause_generator(generator())

    def set_backpressure_generator(self, generator=None):
        if generator:
            self.dev.tx_sink.set_pause_generator(generator())

    def max_payload(self):
        return 128 << ((int(self.dut.cfg_dcommand.value) >> 5) & 0x7)

    def max_read_req(self):
        return 128 << ((int(self.dut.cfg_dcommand.value) >> 12) & 0x7)

    def requester_id(self):
        return PcieId(int(self.dut.cfg_bus_number.value), int(self.dut.cfg_device_number.value),
            int(self.dut.cfg_function_number.value))

    async def send_tlp(self, tlp):
        await self.tx_source.send(Series7PcieFrame(tlp))

    async def recv_cpl(self, tag, timeout=0, timeout_unit='ns'):
        queue = self.rx_cpl_queues[tag]
        sync = self.rx_cpl_sync[tag]

        if not queue.empty():
            return queue.get_nowait()

        sync.clear()
        if timeout:
            await First(sync.wait(), Timer(timeout, timeout_unit))
        else:
            await sync.wait()

        if not queue.empty():
            return queue.get_nowait()

        return None

    async def alloc_tag(self):
        tag_count = min(256 if self.dev.functions[0].pcie_cap.extended_tag_field_enable else 32, self.tag_count)

        while True:
            tag = self.current_tag
            for k in range(tag_count):
                tag = (tag + 1) % tag_count
                if not self.tag_active[tag]:
                    self.tag_active[tag] = True
                    self.current_tag = tag
                    return tag

            self.tag_release.clear()
            await self.tag_release.wait()

    def release_tag(self, tag):
        assert self.tag_active[tag]
        self.tag_active[tag] = False
        self.tag_release.set()

    async def perform_nonposted_operation(self, req, timeout=0, timeout_unit='ns'):
        completions = []

        req.tag = await self.alloc_tag()
        await self.send_tlp(req)

        while True:
            cpl = await self.recv_cpl(req.tag, timeout, timeout_unit)

            if not cpl:
                break

            completions.append(cpl)

            if cpl.status != CplStatus.SC:
                break
            elif req.fmt_type in {TlpType.MEM_READ, TlpType.MEM_READ_64}:
                if cpl.byte_count <= cpl.length*4 - (cpl.lower_address & 0x3):
                    break
                if cpl.fmt_type in {TlpType.CPL, TlpType.CPL_LOCKED}:
                    break
            else:
                break

        self.release_tag(req.tag)

        return completions

    async def dma_mem_write(self, addr, data):
        n = 0

        zero_len = len(data) == 0
        if zero_len:
            data = b'\x00'

        while n < len(data):
            req = Tlp()
            if addr > 0xffffffff:
                req.fmt_type = TlpType.MEM_WRITE_64
            else:
                req.fmt_type = TlpType.MEM_WRITE
            req.requester_id = self.requester_id()

            first_pad = addr % 4
            byte_length = len(data)-n
            byte_length = min(byte_length, self.max_payload()-first_pad)
            byte_length = min(byte_length, 0x1000 - (addr & 0xfff))
            req.set_addr_be_data(addr, data[n:n+byte_length])

            if zero_len:
                req.first_be = 0

            await self.send_tlp(req)

            n += byte_length
            addr += byte_length

    async def dma_mem_read(self, addr, length, timeout=0, timeout_unit='ns'):
        data = bytearray()
        n = 0

        zero_len = length <= 0
        if zero_len:
            length = 1

        op_list = []

        while n < length:
            req = Tlp()
            if addr > 0xffffffff:
                req.fmt_type = TlpType.MEM_READ_64
            else:
                req.fmt_type = TlpType.MEM_READ
            req.requester_id = self.requester_id()

            first_pad = addr % 4
            byte_length = length-n
            if byte_length > self.max_read_req() - first_pad:
                byte_length = min(byte_length, self.max_read_req() - (addr & 0x7f))
            byte_length = min(byte_length, 0x1000 - (addr & 0xfff))
            req.set_addr_be(addr, byte_length)

            if zero_len:
                req.first_be = 0

            op_list.append((byte_length, cocotb.start_soon(self.perform_nonposted_operation(req, timeout, timeout_unit))))

            n += byte_length
            addr += byte_length

        for byte_length, op in op_list:
            cpl_list = await op.join()

            m = 0

            while m < byte_length:
                if not cpl_list:
                    raise Exception("Timeout")

                cpl = cpl_list.pop(0)

                if cpl.status != CplStatus.SC:
                    raise Exception("Unsuccessful completion")

                assert cpl.byte_count+3+(cpl.lower_address & 3) >= cpl.length*4
                assert cpl.byte_count == max(byte_length - m, 1)

                d = cpl.get_data()

                offset = cpl.lower_address & 3
                data.extend(d[offset:offset+cpl.byte_count])

                m += len(d)-offset

        if zero_len:
            return b''

        return bytes(data[:length])

    def _write_region(self, region, addr, data, first_be, last_be, length):
        offset = 0
        start_offset = None

        mask = first_be
        for k in range(4):
            if mask & (1 << k):
                if start_offset is None:
                    start_offset = offset
            else:
                if start_offset is not None and offset != start_offset:
                    self.regions[region][addr+start_offset:addr+offset] = data[start_offset:offset]
                start_offset = None
            offset += 1

        if length > 2:
            if start_offset is None:
                start_offset = offset
            offset += (length-2)*4

        if length > 1:
            mask = last_be
            for k in range(4):
                if mask & (1 << k):
                    if start_offset is None:
                        start_offset = offset
                else:
                    if start_offset is not None and offset != start_offset:
                        self.regions[region][addr+start_offset:addr+offset] = data[start_offset:offset]
                    start_offset = None
                offset += 1

        if start_offset is not None and offset != start_offset:
            self.regions[region][addr+start_offset:addr+offset] = data[start_offset:offset]

    async def _run_rx(self):
        while True:
            frame = await self.rx_sink.recv()
            tlp = frame.to_tlp()

            self.log.debug("RX TLP: %r", tlp)

            if tlp.fmt_type in {TlpType.CPL, TlpType.CPL_DATA, TlpType.CPL_LOCKED, TlpType.CPL_LOCKED_DATA}:
                assert frame.bar_hit == 0
                self.rx_cpl_queues[tlp.tag].put_nowait(tlp)
                self.rx_cpl_sync[tlp.tag].set()
                continue

            self.req_log.append(tlp.fmt_type)

            # BAR from bar_hit: lowest set bit
            assert frame.bar_hit != 0
            region = (frame.bar_hit & -frame.bar_hit).bit_length()-1
            assert self.regions[region] is not None
            self.bar_hit_log.setdefault(region, set()).add(frame.bar_hit)

            completer_id = self.requester_id()

            if tlp.fmt_type == TlpType.IO_READ:
                self.log.info("IO read")
                cpl = Tlp.create_completion_data_for_tlp(tlp, completer_id)
                addr = tlp.address % len(self.regions[region])
                data = bytearray(4)
                for k in range(4):
                    if tlp.first_be & (1 << k):
                        data[k] = self.regions[region][addr+k]
                cpl.set_data(data)
                cpl.byte_count = 4
                cpl.length = 1
                await self.send_tlp(cpl)

            elif tlp.fmt_type == TlpType.IO_WRITE:
                self.log.info("IO write")
                cpl = Tlp.create_completion_for_tlp(tlp, completer_id)
                addr = tlp.address % len(self.regions[region])
                self._write_region(region, addr, tlp.get_data(), tlp.first_be, 0, 1)
                await self.send_tlp(cpl)

            elif tlp.fmt_type in {TlpType.MEM_READ, TlpType.MEM_READ_64}:
                self.log.info("Memory read")
                addr = tlp.address % len(self.regions[region])
                data = self.regions[region][addr:addr+tlp.length*4]

                m = 0
                n = 0
                addr = tlp.address+tlp.get_first_be_offset()
                dw_length = tlp.length
                byte_length = tlp.get_be_byte_count()

                while m < dw_length:
                    cpl = Tlp.create_completion_data_for_tlp(tlp, completer_id)

                    cpl_dw_length = dw_length - m
                    cpl_byte_length = byte_length - n
                    cpl.byte_count = cpl_byte_length
                    if cpl_dw_length > self.max_payload()//4:
                        cpl_dw_length = self.max_payload()//4
                        cpl_dw_length -= (addr & 0x7c) >> 2

                    cpl.lower_address = addr & 0x7f

                    cpl.set_data(data[m*4:(m+cpl_dw_length)*4])

                    await self.send_tlp(cpl)

                    m += cpl_dw_length
                    n += cpl_dw_length*4 - (addr & 3)
                    addr += cpl_dw_length*4 - (addr & 3)

            elif tlp.fmt_type in {TlpType.MEM_WRITE, TlpType.MEM_WRITE_64}:
                self.log.info("Memory write")
                addr = tlp.address % len(self.regions[region])
                self._write_region(region, addr, tlp.get_data(), tlp.first_be, tlp.last_be, tlp.length)


async def start(tb, dut, master=False):
    await FallingEdge(dut.user_reset_out)
    await Timer(100, 'ns')

    await tb.rc.enumerate()

    dev = tb.rc.find_device(tb.dev.functions[0].pcie_id)
    await dev.enable_device()
    if master:
        await dev.set_master()
    return dev


def cycle_pause():
    return itertools.cycle([1, 1, 1, 0])


@cocotb.test()
@cocotb.parametrize(
    (("idle_inserter", "backpressure_inserter"), [(None, None), (cycle_pause, cycle_pause)]),
)
async def run_test_mem(dut, idle_inserter=None, backpressure_inserter=None):

    tb = TB(dut)

    tb.set_idle_generator(idle_inserter)
    tb.set_backpressure_generator(backpressure_inserter)

    dev = await start(tb, dut)

    dev_bar0 = dev.bar_window[0]
    dev_bar1 = dev.bar_window[1]
    dev_bar3 = dev.bar_window[3]

    for length in list(range(0, 8)):
        for offset in list(range(8)):
            tb.log.info("IO operation length: %d offset: %d", length, offset)
            test_data = bytearray([x % 256 for x in range(length)])

            await dev_bar3.write(offset, test_data, timeout=5000)
            assert tb.regions[3][offset:offset+length] == test_data

            assert await dev_bar3.read(offset, length, timeout=5000) == test_data

    for length in list(range(0, 32))+[1024]:
        for offset in list(range(8))+list(range(4096-8, 4096)):
            tb.log.info("Memory operation (32-bit BAR) length: %d offset: %d", length, offset)
            test_data = bytearray([x % 256 for x in range(length)])

            await dev_bar0.write(offset, test_data, timeout=100)
            await dev_bar0.read(offset, 0, timeout=5000)
            assert tb.regions[0][offset:offset+length] == test_data

            assert await dev_bar0.read(offset, length, timeout=5000) == test_data

    for length in list(range(0, 32))+[1024]:
        for offset in list(range(8))+list(range(4096-8, 4096)):
            tb.log.info("Memory operation (64-bit BAR) length: %d offset: %d", length, offset)
            test_data = bytearray([x % 256 for x in range(length)])

            await dev_bar1.write(offset, test_data, timeout=100)
            await dev_bar1.read(offset, 0, timeout=5000)
            assert tb.regions[1][offset:offset+length] == test_data

            assert await dev_bar1.read(offset, length, timeout=5000) == test_data

    # bar_hit: one bit for 32-bit/IO BARs; two adjacent bits for a 64-bit BAR
    # with a 64-bit address, one if it was placed below 4 GB
    bar1_upper = tb.dev.functions[0].bar[2]
    tb.log.info("bar_hit values: %r, BAR1 upper address 0x%08x", tb.bar_hit_log, bar1_upper)
    assert tb.bar_hit_log[0] == {0x01}
    assert tb.bar_hit_log[3] == {0x08}
    if bar1_upper:
        assert tb.bar_hit_log[1] == {0x06}
    else:
        assert tb.bar_hit_log[1] == {0x02}

    await RisingEdge(dut.user_clk_out)
    await RisingEdge(dut.user_clk_out)


@cocotb.test()
@cocotb.parametrize(
    (("idle_inserter", "backpressure_inserter"), [(None, None), (cycle_pause, cycle_pause)]),
)
async def run_test_dma(dut, idle_inserter=None, backpressure_inserter=None):

    tb = TB(dut)

    mem = tb.rc.mem_pool.alloc_region(16*1024*1024)
    mem_base = mem.get_absolute_address(0)

    tb.set_idle_generator(idle_inserter)
    tb.set_backpressure_generator(backpressure_inserter)

    dev = await start(tb, dut, master=True)

    assert int(dut.cfg_command.value) & 0x4, "bus master enable not reported on cfg_command"

    for length in list(range(0, 32))+[1024, 4096]:
        for offset in list(range(8))+list(range(4096-8, 4096)):
            tb.log.info("Memory operation (DMA) length: %d offset: %d", length, offset)
            addr = mem_base+offset
            test_data = bytearray([x % 256 for x in range(length)])

            await tb.dma_mem_write(addr, test_data)
            # wait for write to complete
            await tb.dma_mem_read(addr, 0, 50000, 'ns')
            assert mem[offset:offset+length] == test_data

            assert await tb.dma_mem_read(addr, length, 50000, 'ns') == test_data

    tb.log.info("straddled beats: %d, mid-beat starts: %d", tb.straddle_count, tb.mid_start_count)
    # TLPs only straddle when they queue up behind a stalled interface
    if len(dut.m_axis_rx_tdata) == 128 and backpressure_inserter is not None:
        assert tb.straddle_count > 0
    if len(dut.m_axis_rx_tdata) == 64:
        assert tb.straddle_count == 0 and tb.mid_start_count == 0

    await RisingEdge(dut.user_clk_out)
    await RisingEdge(dut.user_clk_out)


@cocotb.test()
@cocotb.parametrize(
    (("idle_inserter", "backpressure_inserter"), [(None, None), (cycle_pause, cycle_pause)]),
)
async def run_test_msi(dut, idle_inserter=None, backpressure_inserter=None):

    tb = TB(dut)

    tb.set_idle_generator(idle_inserter)
    tb.set_backpressure_generator(backpressure_inserter)

    dev = await start(tb, dut, master=True)
    await dev.alloc_irq_vectors(32, 32)

    for _ in range(4):
        await RisingEdge(dut.user_clk_out)

    assert int(dut.cfg_interrupt_msienable.value)
    assert int(dut.cfg_interrupt_mmenable.value) == 5

    for k in range(32):
        tb.log.info("Send MSI %d", k)

        event = dev.msi_vectors[k].event
        event.clear()

        await RisingEdge(dut.user_clk_out)
        dut.cfg_interrupt_di.value = k
        dut.cfg_interrupt.value = 1
        await RisingEdge(dut.user_clk_out)
        while not int(dut.cfg_interrupt_rdy.value):
            await RisingEdge(dut.user_clk_out)
        dut.cfg_interrupt.value = 0

        await event.wait()

    await RisingEdge(dut.user_clk_out)
    await RisingEdge(dut.user_clk_out)


@cocotb.test()
async def run_test_cfg(dut, idle_inserter=None, backpressure_inserter=None):

    tb = TB(dut)

    dev = await start(tb, dut, master=True)
    func = tb.dev.functions[0]

    for _ in range(4):
        await RisingEdge(dut.user_clk_out)

    # status outputs follow config space
    assert int(dut.cfg_bus_number.value) == func.pcie_id.bus
    assert int(dut.cfg_device_number.value) == func.pcie_id.device
    assert (int(dut.cfg_dcommand.value) >> 5) & 0x7 == func.pcie_cap.max_payload_size
    assert (int(dut.cfg_dcommand.value) >> 12) & 0x7 == func.pcie_cap.max_read_request_size
    assert (int(dut.cfg_dcommand.value) >> 8) & 0x1 == int(func.pcie_cap.extended_tag_field_enable)
    assert (int(dut.cfg_lcommand.value) >> 3) & 0x1 == int(func.pcie_cap.read_completion_boundary)
    assert int(dut.cfg_command.value) & 0x6 == 0x6
    assert int(dut.user_lnk_up.value)

    # configuration management interface: read vendor/device ID
    await RisingEdge(dut.user_clk_out)
    dut.cfg_mgmt_dwaddr.value = 0
    dut.cfg_mgmt_rd_en.value = 1
    await RisingEdge(dut.user_clk_out)
    while not int(dut.cfg_mgmt_rd_wr_done.value):
        await RisingEdge(dut.user_clk_out)
    dut.cfg_mgmt_rd_en.value = 0
    assert int(dut.cfg_mgmt_do.value) == await func.read_config_register(0)

    # transmit credits available on fc_* (fc_sel = 4)
    dut.fc_sel.value = 4
    for _ in range(4):
        await RisingEdge(dut.user_clk_out)
    fc_state = tb.dev.upstream_port.fc_state[0]
    for sig, st, mask in [(dut.fc_ph, fc_state.ph, 0xff), (dut.fc_nph, fc_state.nph, 0xff),
            (dut.fc_pd, fc_state.pd, 0xfff), (dut.fc_npd, fc_state.npd, 0xfff)]:
        exp = (mask >> 1) if st.tx_is_infinite() else min(st.tx_credits_available, mask >> 1)
        assert int(sig.value) == exp
    assert int(dut.fc_nph.value) > 0

    # credit limit (fc_sel = 5)
    dut.fc_sel.value = 5
    for _ in range(4):
        await RisingEdge(dut.user_clk_out)
    if not fc_state.ph.tx_is_infinite():
        assert int(dut.fc_ph.value) == fc_state.ph.tx_credit_limit & 0xff

    await RisingEdge(dut.user_clk_out)
    await RisingEdge(dut.user_clk_out)


@cocotb.test()
async def run_test_np_ok(dut, idle_inserter=None, backpressure_inserter=None):
    """After rx_np_ok drops, at most two more non-posted TLPs arrive; posted ones pass"""

    tb = TB(dut)

    dev = await start(tb, dut)
    dev_bar0 = dev.bar_window[0]

    dut.rx_np_ok.value = 0
    for _ in range(8):
        await RisingEdge(dut.user_clk_out)
    tb.req_log.clear()

    reads = [cocotb.start_soon(dev_bar0.read(0x100+4*k, 4, timeout=50000)) for k in range(4)]
    await Timer(500, 'ns')
    await dev_bar0.write(0x200, b'\x11\x22\x33\x44')
    await Timer(1000, 'ns')

    # two reads got through after deassertion, the write overtook the rest
    assert tb.req_log.count(TlpType.MEM_READ) == 2
    assert TlpType.MEM_WRITE in tb.req_log

    dut.rx_np_ok.value = 1
    for r in reads:
        await r.join()
    assert tb.req_log.count(TlpType.MEM_READ) == 4

    await RisingEdge(dut.user_clk_out)
    await RisingEdge(dut.user_clk_out)


@cocotb.test()
async def run_test_np_req(dut, idle_inserter=None, backpressure_inserter=None):
    """rx_np_req mode: one non-posted TLP per cycle of rx_np_req; rx_np_ok ignored"""

    tb = TB(dut, rx_np_req_mode=True)

    dut.rx_np_req.setimmediatevalue(0)

    dev = await start(tb, dut)
    dev_bar0 = dev.bar_window[0]

    tb.req_log.clear()

    reads = [cocotb.start_soon(dev_bar0.read(0x100+4*k, 4, timeout=50000)) for k in range(3)]
    await dev_bar0.write(0x200, b'\x11\x22\x33\x44')
    await Timer(1000, 'ns')

    assert tb.req_log == [TlpType.MEM_WRITE]

    # grant exactly two
    await RisingEdge(dut.user_clk_out)
    dut.rx_np_req.value = 1
    await RisingEdge(dut.user_clk_out)
    await RisingEdge(dut.user_clk_out)
    dut.rx_np_req.value = 0
    await Timer(1000, 'ns')
    assert tb.req_log.count(TlpType.MEM_READ) == 2

    dut.rx_np_req.value = 1
    for r in reads:
        await r.join()
    assert tb.req_log.count(TlpType.MEM_READ) == 3

    await RisingEdge(dut.user_clk_out)
    await RisingEdge(dut.user_clk_out)


@cocotb.test()
async def run_test_tx_err_drop(dut, idle_inserter=None, backpressure_inserter=None):
    """A TLP over the supported Max_Payload_Size is discarded with a tx_err_drop pulse"""

    tb = TB(dut)

    mem = tb.rc.mem_pool.alloc_region(1024*1024)
    mem_base = mem.get_absolute_address(0)

    dev = await start(tb, dut, master=True)

    drops = 0

    async def count_drops():
        nonlocal drops
        while True:
            await RisingEdge(dut.user_clk_out)
            if int(dut.tx_err_drop.value):
                drops += 1

    cocotb.start_soon(count_drops())

    # 512-byte write with 256-byte supported MPS
    req = Tlp()
    req.fmt_type = TlpType.MEM_WRITE
    req.requester_id = tb.requester_id()
    req.set_addr_be_data(mem_base, bytes(range(256))*2)
    await tb.send_tlp(req)

    # a legal write afterwards still goes through
    await tb.dma_mem_write(mem_base+0x1000, b'\xaa'*16)
    await tb.dma_mem_read(mem_base+0x1000, 0, 50000, 'ns')

    assert mem[0:512] == bytes(512)
    assert mem[0x1000:0x1010] == b'\xaa'*16
    assert drops == 1

    await RisingEdge(dut.user_clk_out)
    await RisingEdge(dut.user_clk_out)


@cocotb.test()
async def run_test_cfg_gnt(dut, idle_inserter=None, backpressure_inserter=None):
    """Config completions wait for tx_cfg_gnt"""

    tb = TB(dut, cfg_gnt_delay=5)

    dev = await start(tb, dut)
    dev_bar0 = dev.bar_window[0]

    await dev_bar0.write(0, b'\xaa\xbb\xcc\xdd')
    assert await dev_bar0.read(0, 4, timeout=5000) == b'\xaa\xbb\xcc\xdd'

    await RisingEdge(dut.user_clk_out)
    await RisingEdge(dut.user_clk_out)


# cocotb-test

tests_dir = os.path.dirname(__file__)


@pytest.mark.parametrize(("data_width", "mid_start"), [(64, 0), (128, 0), (128, 0.3)])
def test_pcie_series7(request, data_width, mid_start):
    dut = "test_pcie_series7"
    module = os.path.splitext(os.path.basename(__file__))[0]
    toplevel = dut

    sources = [
        os.path.join(tests_dir, f"{dut}.v"),
    ]

    parameters = {}

    parameters['DATA_WIDTH'] = data_width

    extra_env = {f'PARAM_{k}': str(v) for k, v in parameters.items()}
    extra_env['MID_START'] = str(mid_start)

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
