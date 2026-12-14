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

# Intel Stratix V Avalon-ST Hard IP for PCIe model: Endpoint, 256-bit
# interface, single packet per cycle, one function.
#
# Derived from the Arria 10 model: the Stratix V Hard IP is the same
# generation, and the interface facts below are checked against the
# Stratix V Avalon-ST Interface for PCIe Solutions User Guide (UG-01097_avst,
# rev 2020.06.02): payload alignment (Fig. 5-16, identical to the Arria 10
# layout), empty in qwords and rx_st_bar (Table 5-1), tl_cfg_ctl slot map
# (Fig. 5-40), tl_cfg_sts (Table 5-17), 8-cycle tl_cfg_add slots,
# link width/rate/clock combinations (Table 1-5), MSI interface (Table 5-9).
#
# The one interface difference from Arria 10 is TX flow control: the
# Stratix V Hard IP presents the credit limits (or, with tx_cons_cred_sel,
# the consumed counters) for all three credit types in parallel on
# tx_cred_hdrfcp/np/cp and tx_cred_datafcp/np/cp, instead of one type at a
# time selected by tx_cred_fc_sel. The latency from tx_cons_cred_sel to the
# outputs is not known (see CONS_SELECT_LATENCY).
#
# readyLatency: the Stratix V IP declares 3 on both rx_st and tx_st
# (pcie_sv_port.tcl in Quartus Prime Standard), although the guide
# recommends 2 for tx_st (the same text as the Arria 10 guide).

import cocotb
from cocotb.clock import Clock
from cocotb.queue import Queue
from cocotb.triggers import RisingEdge, FallingEdge, Timer, First

from cocotbext.pcie.core import Device, Endpoint, __version__
from cocotbext.pcie.core.caps import MsiCapability, MsixCapability
from cocotbext.pcie.core.caps import AerExtendedCapability, PcieExtendedCapability
from cocotbext.pcie.core.utils import PcieId
from cocotbext.pcie.core.tlp import Tlp, TlpType

from .interface import S5PcieFrame, S5PcieSource, S5PcieSink


valid_configs = [
    # speed, links, width, freq (256-bit rows of UG-01097 Table 1-5)
    (2,  8, 256, 125.0e6),
    (3,  4, 256, 125.0e6),
    (3,  8, 256, 250.0e6),
]

# Avalon-ST readyLatency declared by the Hard IP for rx_st and tx_st
RX_READY_LATENCY = 3
TX_READY_LATENCY = 3

# tx_cons_cred_sel to tx_cred_hdrfc*/tx_cred_datafc* latency: an assumption,
# the Arria 10 select latency. The guide does not give it, and the IP
# passes tx_cons_cred_sel straight into the hard block (reservedin[9]),
# whose simulation model is encrypted, so it could not be checked.
CONS_SELECT_LATENCY = 2


class S5PcieFunction(Endpoint):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)

        # PCIe capabilities
        self.register_capability(self.pm_cap, offset=0x10)

        self.msi_cap = MsiCapability()
        self.msi_cap.msi_64bit_address_capable = 1
        # no MSI mask slot on the tl_cfg interface: per-vector masking off
        self.msi_cap.msi_per_vector_mask_capable = 0
        self.register_capability(self.msi_cap, offset=0x14)

        self.register_capability(self.pcie_cap, offset=0x1c)

        self.msix_cap = MsixCapability()
        self.register_capability(self.msix_cap, offset=0x2c)

        # PCIe extended capabilities
        self.aer_ext_cap = AerExtendedCapability()
        self.register_capability(self.aer_ext_cap, offset=0x40)

        self.pcie_ext_cap = PcieExtendedCapability()
        self.register_capability(self.pcie_ext_cap, offset=0x62)


def init_signal(sig, width=None, initval=None):
    if sig is None:
        return None
    if width is not None:
        assert len(sig) == width
    if initval is not None:
        sig.setimmediatevalue(initval)
    return sig


class S5PcieDevice(Device):
    def __init__(self,
            # configuration options
            pcie_generation=None,
            pcie_link_width=None,
            pld_clk_frequency=None,
            max_payload_size=256,
            enable_extended_tag=False,

            msi_enable=False,
            msi_count=1,
            msix_enable=False,
            msix_table_size=0,
            msix_table_bir=0,
            msix_table_offset=0x00000000,
            msix_pba_bir=0,
            msix_pba_offset=0x00000000,

            # RX completion buffer size reported on ko_cpl_spc_*; these are
            # placeholders, the real values depend on the IP configuration
            ko_cpl_spc_header=0x70,
            ko_cpl_spc_data=0x380,

            # cycles each tl_cfg_add slot is held
            cfg_hold_cycles=8,

            # signals
            # Clock and reset
            npor=None,
            pin_perst=None,
            pld_clk_inuse=None,
            pld_core_ready=None,
            reset_status=None,
            serdes_pll_locked=None,
            refclk=None,
            coreclkout_hip=None,

            # RX interface
            rx_bus=None,

            # TX interface
            tx_bus=None,

            # TX credit interface
            tx_cred_hdrfcp=None,
            tx_cred_hdrfcnp=None,
            tx_cred_hdrfccp=None,
            tx_cred_datafcp=None,
            tx_cred_datafcnp=None,
            tx_cred_datafccp=None,
            tx_cons_cred_sel=None,
            tx_cred_fchipcons=None,
            tx_cred_fcinfinite=None,

            # Hard IP status
            ko_cpl_spc_header_sig=None,
            ko_cpl_spc_data_sig=None,
            derr_cor_ext_rcv=None,
            derr_cor_ext_rpl=None,
            derr_rpl=None,
            dlup=None,
            dlup_exit=None,
            ev128ns=None,
            ev1us=None,
            hotrst_exit=None,
            int_status=None,
            l2_exit=None,
            lane_act=None,
            ltssmstate=None,
            rx_par_err=None,
            tx_par_err=None,
            cfg_par_err=None,
            currentspeed=None,

            # Interrupt interface
            app_msi_req=None,
            app_msi_ack=None,
            app_msi_tc=None,
            app_msi_num=None,

            # Configuration output
            tl_cfg_add=None,
            tl_cfg_ctl=None,
            tl_cfg_sts=None,

            *args, **kwargs):

        super().__init__(*args, **kwargs)

        self.log.info("Intel Stratix V Avalon-ST PCIe hard IP core model")
        self.log.info("cocotbext-pcie version %s", __version__)
        self.log.info("Copyright (c) 2021-2025 Alex Forencich")
        self.log.info("https://github.com/alexforencich/cocotbext-pcie")

        self.default_function = S5PcieFunction

        self.dw = None

        self.rx_queue = Queue()

        # configuration options
        self.pcie_generation = pcie_generation
        self.pcie_link_width = pcie_link_width
        self.pld_clk_frequency = pld_clk_frequency
        self.max_payload_size = max_payload_size
        self.enable_extended_tag = enable_extended_tag

        self.msi_enable = msi_enable
        self.msi_count = msi_count
        self.msix_enable = msix_enable
        self.msix_table_size = msix_table_size
        self.msix_table_bir = msix_table_bir
        self.msix_table_offset = msix_table_offset
        self.msix_pba_bir = msix_pba_bir
        self.msix_pba_offset = msix_pba_offset

        self.ko_cpl_spc_header = ko_cpl_spc_header
        self.ko_cpl_spc_data = ko_cpl_spc_data
        self.cfg_hold_cycles = cfg_hold_cycles

        # RX completion buffer, sized like ko_cpl_spc_*
        self.rx_buf_cplh_fc_limit = ko_cpl_spc_header
        self.rx_buf_cpld_fc_limit = ko_cpl_spc_data
        self.rx_buf_cplh_fc_count = 0
        self.rx_buf_cpld_fc_count = 0

        # TLPs the application sent without credits (the Hard IP stalls them)
        self.tx_no_credit_count = 0

        # Hard IP generated TLPs: pending tx_cred_fchipcons pulses, indexed
        # [PH, PD, NPH, NPD, CPLH, CPLD]; index k drives bit 5-k
        self._hip_cons_pending = [0]*6

        # signals

        # Clock and reset
        self.npor = init_signal(npor, 1)
        self.pin_perst = init_signal(pin_perst, 1)
        self.pld_clk_inuse = init_signal(pld_clk_inuse, 1, 0)
        self.pld_core_ready = init_signal(pld_core_ready, 1)
        self.reset_status = init_signal(reset_status, 1, 0)
        self.serdes_pll_locked = init_signal(serdes_pll_locked, 1, 0)
        self.refclk = init_signal(refclk, 1)
        self.coreclkout_hip = init_signal(coreclkout_hip, 1, 0)

        # RX interface
        self.rx_source = None

        if rx_bus is not None:
            self.rx_source = S5PcieSource(rx_bus, self.coreclkout_hip)
            self.rx_source.queue_occupancy_limit_frames = 2
            self.rx_source.ready_latency = RX_READY_LATENCY
            self.dw = self.rx_source.width

        # TX interface
        self.tx_sink = None

        if tx_bus is not None:
            self.tx_sink = S5PcieSink(tx_bus, self.coreclkout_hip, check_valid_gaps=True)
            self.tx_sink.queue_occupancy_limit_frames = 2
            self.tx_sink.ready_latency = TX_READY_LATENCY
            self.dw = self.tx_sink.width

        # TX credit interface, indexed by credit type (P, NP, CPL)
        self.tx_cred_hdrfc = [
            init_signal(tx_cred_hdrfcp, 8, 0),
            init_signal(tx_cred_hdrfcnp, 8, 0),
            init_signal(tx_cred_hdrfccp, 8, 0),
        ]
        self.tx_cred_datafc = [
            init_signal(tx_cred_datafcp, 12, 0),
            init_signal(tx_cred_datafcnp, 12, 0),
            init_signal(tx_cred_datafccp, 12, 0),
        ]
        self.tx_cons_cred_sel = init_signal(tx_cons_cred_sel, 1)
        self.tx_cred_fchipcons = init_signal(tx_cred_fchipcons, 6, 0)
        self.tx_cred_fcinfinite = init_signal(tx_cred_fcinfinite, 6, 0)

        # Hard IP status
        self.ko_cpl_spc_header_sig = init_signal(ko_cpl_spc_header_sig, 8, ko_cpl_spc_header)
        self.ko_cpl_spc_data_sig = init_signal(ko_cpl_spc_data_sig, 12, ko_cpl_spc_data)
        self.derr_cor_ext_rcv = init_signal(derr_cor_ext_rcv, 1, 0)
        self.derr_cor_ext_rpl = init_signal(derr_cor_ext_rpl, 1, 0)
        self.derr_rpl = init_signal(derr_rpl, 1, 0)
        self.dlup = init_signal(dlup, 1, 0)
        self.dlup_exit = init_signal(dlup_exit, 1, 1)
        self.ev128ns = init_signal(ev128ns, 1, 0)
        self.ev1us = init_signal(ev1us, 1, 0)
        self.hotrst_exit = init_signal(hotrst_exit, 1, 1)
        self.int_status = init_signal(int_status, 4, 0)
        self.l2_exit = init_signal(l2_exit, 1, 1)
        self.lane_act = init_signal(lane_act, 4, 0)
        self.ltssmstate = init_signal(ltssmstate, 5, 0)
        self.rx_par_err = init_signal(rx_par_err, 1, 0)
        self.tx_par_err = init_signal(tx_par_err, 2, 0)
        self.cfg_par_err = init_signal(cfg_par_err, 1, 0)
        self.currentspeed = init_signal(currentspeed, 2, 0)

        # Interrupt interface
        self.app_msi_req = init_signal(app_msi_req, 1)
        self.app_msi_ack = init_signal(app_msi_ack, 1, 0)
        self.app_msi_tc = init_signal(app_msi_tc, 3)
        self.app_msi_num = init_signal(app_msi_num, 5)

        # Configuration output
        self.tl_cfg_add = init_signal(tl_cfg_add, 4, 0)
        self.tl_cfg_ctl = init_signal(tl_cfg_ctl, 32, 0)
        self.tl_cfg_sts = init_signal(tl_cfg_sts, 53, 0)

        # validate parameters
        assert self.dw == 256

        # rescale clock frequency
        if self.pld_clk_frequency is not None and self.pld_clk_frequency < 1e6:
            self.pld_clk_frequency *= 1e6

        if not self.pcie_generation or not self.pcie_link_width or not self.pld_clk_frequency:
            self.log.info("Incomplete configuration specified, attempting to select reasonable options")
            # guess some reasonable values for unspecified parameters
            for config in reversed(valid_configs):
                # find configuration matching specified parameters
                if self.pcie_generation is not None and self.pcie_generation != config[0]:
                    continue
                if self.pcie_link_width is not None and self.pcie_link_width != config[1]:
                    continue
                if self.dw != config[2]:
                    continue
                if self.pld_clk_frequency is not None and self.pld_clk_frequency != config[3]:
                    continue

                # set the unspecified parameters
                if self.pcie_generation is None:
                    self.log.info("Setting PCIe speed to gen %d", config[0])
                    self.pcie_generation = config[0]
                if self.pcie_link_width is None:
                    self.log.info("Setting PCIe link width to x%d", config[1])
                    self.pcie_link_width = config[1]
                if self.pld_clk_frequency is None:
                    self.log.info("Setting user clock frequency to %d MHz", config[3]/1e6)
                    self.pld_clk_frequency = config[3]
                break

        self.log.info("Intel Stratix V Avalon-ST PCIe hard IP core configuration:")
        self.log.info("  PCIe speed: gen %d", self.pcie_generation)
        self.log.info("  PCIe link width: x%d", self.pcie_link_width)
        self.log.info("  PLD clock frequency: %d MHz", self.pld_clk_frequency/1e6)
        self.log.info("  Max payload size: %d", self.max_payload_size)
        self.log.info("  Enable extended tag: %s", self.enable_extended_tag)
        self.log.info("  Enable MSI: %s", self.msi_enable)
        self.log.info("  MSI vector count: %d", self.msi_count)
        self.log.info("  Enable MSIX: %s", self.msix_enable)
        self.log.info("  MSIX table size: %d", self.msix_table_size)
        self.log.info("  MSIX table BIR: %d", self.msix_table_bir)
        self.log.info("  MSIX table offset: 0x%08x", self.msix_table_offset)
        self.log.info("  MSIX PBA BIR: %d", self.msix_pba_bir)
        self.log.info("  MSIX PBA offset: 0x%08x", self.msix_pba_offset)
        self.log.info("  ko_cpl_spc_header: %d", self.ko_cpl_spc_header)
        self.log.info("  ko_cpl_spc_data: %d", self.ko_cpl_spc_data)
        self.log.info("  tl_cfg slot hold: %d cycles", self.cfg_hold_cycles)

        assert self.pcie_generation in {1, 2, 3}
        assert self.pcie_link_width in {1, 2, 4, 8}
        assert self.pld_clk_frequency in {125e6, 250e6}
        assert self.max_payload_size in {128, 256, 512, 1024, 2048}

        # check for valid configuration
        config_valid = False
        for config in valid_configs:
            if self.pcie_generation != config[0]:
                continue
            if self.pcie_link_width != config[1]:
                continue
            if self.dw != config[2]:
                continue
            if self.pld_clk_frequency != config[3]:
                continue

            config_valid = True
            break

        assert config_valid, "link speed/link width/clock speed/interface width setting combination not valid"

        # configure port
        self.upstream_port.max_link_speed = self.pcie_generation
        self.upstream_port.max_link_width = self.pcie_link_width

        # configure function
        self.make_function()

        func = self.functions[0]

        if self.msi_enable:
            func.msi_cap.msi_multiple_message_capable = (self.msi_count-1).bit_length()
        else:
            func.deregister_capability(func.msi_cap)

        if self.msix_enable:
            func.msix_cap.msix_table_size = self.msix_table_size
            func.msix_cap.msix_table_bar_indicator_register = self.msix_table_bir
            func.msix_cap.msix_table_offset = self.msix_table_offset
            func.msix_cap.msix_pba_bar_indicator_register = self.msix_pba_bir
            func.msix_cap.msix_pba_offset = self.msix_pba_offset
        else:
            func.deregister_capability(func.msix_cap)

        func.pcie_cap.max_payload_size_supported = (self.max_payload_size//128-1).bit_length()
        func.pcie_cap.extended_tag_supported = self.enable_extended_tag

        # fork coroutines

        if self.coreclkout_hip is not None:
            cocotb.start_soon(Clock(self.coreclkout_hip, int(1e9/self.pld_clk_frequency), units="ns").start())

        if self.rx_source is not None:
            cocotb.start_soon(self._run_rx_logic())
        if self.tx_sink is not None:
            cocotb.start_soon(self._run_tx_logic())
        if any(sig is not None for sig in self.tx_cred_hdrfc + self.tx_cred_datafc):
            cocotb.start_soon(self._run_tx_fc_logic())
        if self.app_msi_req is not None:
            cocotb.start_soon(self._run_int_logic())
        if self.tl_cfg_ctl is not None:
            cocotb.start_soon(self._run_cfg_out_logic())

        cocotb.start_soon(self._run_reset())

    async def upstream_recv(self, tlp):
        self.log.debug("Got downstream TLP: %r", tlp)

        if tlp.fmt_type in {TlpType.CFG_READ_0, TlpType.CFG_WRITE_0}:
            # config type 0

            # capture address information
            self.bus_num = tlp.completer_id.bus

            # pass TLP to function
            for f in self.functions:
                if f.pcie_id == tlp.completer_id:
                    await f.upstream_recv(tlp)
                    return

            tlp.release_fc()

            self.log.warning("Function not found: failed to route config type 0 TLP: %r", tlp)
        elif tlp.fmt_type in {TlpType.CFG_READ_1, TlpType.CFG_WRITE_1}:
            # config type 1

            tlp.release_fc()

            self.log.warning("Malformed TLP: endpoint received config type 1 TLP: %r", tlp)
        elif tlp.fmt_type in {TlpType.CPL, TlpType.CPL_DATA, TlpType.CPL_LOCKED, TlpType.CPL_LOCKED_DATA}:
            # Completion

            for f in self.functions:
                if f.pcie_id == tlp.requester_id:

                    frame = S5PcieFrame.from_tlp(tlp)

                    # check and track buffer occupancy
                    data_fc = tlp.get_data_credits()

                    if self.rx_buf_cplh_fc_count+1 <= self.rx_buf_cplh_fc_limit and self.rx_buf_cpld_fc_count+data_fc <= self.rx_buf_cpld_fc_limit:
                        self.rx_buf_cplh_fc_count += 1
                        self.rx_buf_cpld_fc_count += data_fc
                        await self.rx_queue.put((tlp, frame))
                    else:
                        self.log.warning("No space in RX completion buffer, dropping TLP: CPLH %d (limit %d), CPLD %d (limit %d)",
                            self.rx_buf_cplh_fc_count, self.rx_buf_cplh_fc_limit, self.rx_buf_cpld_fc_count, self.rx_buf_cpld_fc_limit)

                    tlp.release_fc()

                    return

            tlp.release_fc()

            self.log.warning("Unexpected completion: failed to route completion to function: %r", tlp)
            return  # no UR response for completion
        elif tlp.fmt_type in {TlpType.IO_READ, TlpType.IO_WRITE}:
            # IO read/write

            for f in self.functions:
                bar = f.match_bar(tlp.address, True)
                if bar:

                    frame = S5PcieFrame.from_tlp(tlp)

                    # one-hot BAR hit
                    frame.bar = 1 << bar[0]

                    await self.rx_queue.put((tlp, frame))

                    tlp.release_fc()

                    return

            tlp.release_fc()

            self.log.warning("No BAR match: IO request did not match any BARs: %r", tlp)
        elif tlp.fmt_type in {TlpType.MEM_READ, TlpType.MEM_READ_64, TlpType.MEM_WRITE, TlpType.MEM_WRITE_64}:
            # Memory read/write

            for f in self.functions:
                bar = f.match_bar(tlp.address)
                if bar:

                    frame = S5PcieFrame.from_tlp(tlp)

                    # one-hot BAR hit; a 64-bit BAR reports its lower index
                    frame.bar = 1 << bar[0]

                    await self.rx_queue.put((tlp, frame))

                    tlp.release_fc()

                    return

            tlp.release_fc()

            if tlp.fmt_type in {TlpType.MEM_WRITE, TlpType.MEM_WRITE_64}:
                self.log.warning("No BAR match: memory write request did not match any BARs: %r", tlp)
                return  # no UR response for write request
            else:
                self.log.warning("No BAR match: memory read request did not match any BARs: %r", tlp)
        else:
            raise Exception("TODO")

        # Unsupported request
        cpl = Tlp.create_ur_completion_for_tlp(tlp, PcieId(self.bus_num, 0, 0))
        self.log.debug("UR Completion: %r", cpl)
        await self.upstream_send(cpl)

    async def upstream_send(self, tlp):
        # TLPs generated inside the Hard IP (config completions, MSI writes,
        # UR completions) consume link credits the application does not
        # see: report them on tx_cred_fchipcons
        fc = tlp.get_fc_type().value
        self._hip_cons_pending[2*fc] += 1
        if tlp.has_data():
            self._hip_cons_pending[2*fc+1] += tlp.get_data_credits()
        await super().upstream_send(tlp)

    async def _app_send(self, tlp):
        # TLPs from the application, accounted for by the application
        fc_state = self.upstream_port.fc_state[0]
        if not fc_state.tx_tlp_has_credit(tlp):
            # the Hard IP holds the TLP (and tx_st_ready) until credits arrive
            self.tx_no_credit_count += 1
            self.log.warning("Application sent TLP without credits, stalling: %r", tlp)
        await super().upstream_send(tlp)

    async def _run_reset(self):
        clock_edge_event = RisingEdge(self.coreclkout_hip)

        while True:
            await clock_edge_event
            await clock_edge_event

            if self.pld_clk_inuse is not None:
                self.pld_clk_inuse.value = 0
            if self.reset_status is not None:
                self.reset_status.value = 1
            if self.serdes_pll_locked is not None:
                self.serdes_pll_locked.value = 0

            if self.pin_perst is not None:
                if not self.pin_perst.value:
                    await RisingEdge(self.pin_perst)
                await First(FallingEdge(self.pin_perst), Timer(100, 'ns'))
                await First(FallingEdge(self.pin_perst), RisingEdge(self.coreclkout_hip))
                if not self.pin_perst.value:
                    continue
            else:
                await Timer(100, 'ns')
                await clock_edge_event

            if self.pld_clk_inuse is not None:
                self.pld_clk_inuse.value = 1
            if self.reset_status is not None:
                self.reset_status.value = 0
            if self.serdes_pll_locked is not None:
                self.serdes_pll_locked.value = 1

            if self.pin_perst is not None:
                await FallingEdge(self.pin_perst)
            else:
                return

    async def _run_rx_logic(self):
        while True:
            tlp, frame = await self.rx_queue.get()
            await self.rx_source.send(frame)

            self.rx_buf_cplh_fc_count = max(self.rx_buf_cplh_fc_count-1, 0)
            self.rx_buf_cpld_fc_count = max(self.rx_buf_cpld_fc_count-tlp.get_data_credits(), 0)

    async def _run_tx_logic(self):
        while True:
            frame = await self.tx_sink.recv()
            tlp = frame.to_tlp()
            await self._app_send(tlp)

    def _fc_values(self, fc, cons):
        fc_state = self.upstream_port.fc_state[0]
        hdr, data = [(fc_state.ph, fc_state.pd), (fc_state.nph, fc_state.npd), (fc_state.cplh, fc_state.cpld)][fc]
        if cons:
            return hdr.tx_credits_consumed & 0xff, data.tx_credits_consumed & 0xfff
        else:
            return hdr.tx_credit_limit & 0xff, data.tx_credit_limit & 0xfff

    def _fc_infinite(self):
        fc_state = self.upstream_port.fc_state[0]
        val = 0
        for k, st in enumerate([fc_state.ph, fc_state.pd, fc_state.nph, fc_state.npd, fc_state.cplh, fc_state.cpld]):
            if st.tx_is_infinite():
                val |= 1 << (5-k)
        return val

    async def _run_tx_fc_logic(self):
        clock_edge_event = RisingEdge(self.coreclkout_hip)

        # outputs are driven after the edge on which the select is read,
        # which is one register stage already
        cons_delay = [0]*(CONS_SELECT_LATENCY-1)

        while True:
            await clock_edge_event

            cons = int(self.tx_cons_cred_sel.value) if self.tx_cons_cred_sel is not None else 0

            cons_delay.append(cons)
            cons = cons_delay.pop(0)

            # all three credit types in parallel
            for fc in range(3):
                hdr, data = self._fc_values(fc, cons)
                if self.tx_cred_hdrfc[fc] is not None:
                    self.tx_cred_hdrfc[fc].value = hdr
                if self.tx_cred_datafc[fc] is not None:
                    self.tx_cred_datafc[fc].value = data

            infinite = self._fc_infinite()
            if self.tx_cred_fcinfinite is not None:
                self.tx_cred_fcinfinite.value = infinite

            # one pulse per credit, at most one per type per cycle; no pulses
            # for infinite types
            pulses = 0
            for k in range(6):
                if self._hip_cons_pending[k]:
                    self._hip_cons_pending[k] -= 1
                    if not infinite & (1 << (5-k)):
                        pulses |= 1 << (5-k)
            if self.tx_cred_fchipcons is not None:
                self.tx_cred_fchipcons.value = pulses

    async def _run_int_logic(self):
        clock_edge_event = RisingEdge(self.coreclkout_hip)

        while True:
            await clock_edge_event

            # Interrupt interface
            while not int(self.app_msi_req.value):
                await RisingEdge(self.app_msi_req)
                await clock_edge_event

            # issue MSI interrupt; the Hard IP uses only the app_msi_num bits
            # enabled by Multiple Message Enable, the model raises an error
            # for a number out of that range instead
            app_msi_num = int(self.app_msi_num.value)
            app_msi_tc = int(self.app_msi_tc.value)
            await self.functions[0].msi_cap.issue_msi_interrupt(app_msi_num, tc=app_msi_tc)

            self.app_msi_ack.value = 1
            await clock_edge_event
            self.app_msi_ack.value = 0

            while int(self.app_msi_req.value):
                await clock_edge_event

    async def _cfg_slots(self, func):
        """tl_cfg_ctl contents for each tl_cfg_add slot (Endpoint)"""
        cmd = (await func.read_config_register(1)) & 0xffff
        dev_ctrl = (await func.pcie_cap.read_register(2)) & 0xffff
        link_ctrl = (await func.pcie_cap.read_register(4)) & 0xffff
        slot_ctrl = (await func.pcie_cap.read_register(6)) & 0xffff
        dev_ctrl2 = (await func.pcie_cap.read_register(10)) & 0xffff
        link_ctrl2 = (await func.pcie_cap.read_register(12)) & 0xffff
        pmcsr = await func.pm_cap.read_register(1)

        if func.msi_cap in func.capabilities.list:
            msi_ctrl = (await func.msi_cap.read_register(0)) >> 16
            msi_addr = func.msi_cap.msi_message_address
            msi_data = func.msi_cap.msi_message_data
        else:
            msi_ctrl, msi_addr, msi_data = 0, 0, 0

        if func.msix_cap in func.capabilities.list:
            msix_ctrl = (await func.msix_cap.read_register(0)) >> 16
        else:
            msix_ctrl = 0

        busdev = ((func.pcie_id.bus & 0xff) << 5) | (func.pcie_id.device & 0x1f)

        ecrc = (int(bool(func.aer_ext_cap.ecrc_generation_enable)) << 25) | \
            (int(bool(func.aer_ext_cap.ecrc_check_enable)) << 24)

        return {
            0x0: (dev_ctrl << 16) | dev_ctrl2,
            0x1: slot_ctrl,
            0x2: (link_ctrl << 16) | link_ctrl2,
            0x3: cmd << 8,
            0x4: 0,  # root port only
            0x5: (msi_addr & 0xfff) << 20,
            0x6: ((msi_addr >> 32) & 0xfff) << 20,
            0x7: 0,  # root port only
            0x8: 0,  # root port only
            0x9: ((msi_addr >> 12) & 0xfffff) << 12,
            0xa: 0,  # root port only
            0xb: ((msi_addr >> 44) & 0xfffff) << 12,
            0xc: pmcsr,
            0xd: (msix_ctrl << 16) | msi_ctrl,
            0xe: ecrc,  # tx_ecrcgen, rx_ecrccheck; TC/VC map 0 (all TCs on VC0)
            0xf: ((msi_data & 0xffff) << 16) | busdev,
        }

    async def _run_cfg_out_logic(self):
        clock_edge_event = RisingEdge(self.coreclkout_hip)

        while True:
            func = self.functions[0]
            slots = await self._cfg_slots(func)

            if self.tl_cfg_sts is not None:
                link_status = ((await func.pcie_cap.read_register(4)) >> 16) & 0xffff
                dev_status = ((await func.pcie_cap.read_register(2)) >> 16) & 0xf
                self.tl_cfg_sts.value = (dev_status << 49) | (link_status << 31)

            for addr in range(16):
                self.tl_cfg_add.value = addr
                self.tl_cfg_ctl.value = slots[addr]
                for _ in range(self.cfg_hold_cycles):
                    await clock_edge_event
