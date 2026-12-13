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

# Xilinx 7 Series Integrated Block for PCI Express (pcie_7x, Gen2) model:
# Endpoint, 64-bit or 128-bit AXI4-Stream interface, one function.
#
# Port names follow the pcie_7x v3.3 IP top level (active-high cfg_* names).
# Configuration space layout follows the IP defaults (PM 0x40, MSI 0x48,
# PCIe 0x60, MSI-X 0x9C).
#
# Behaviour from PG054 v3.3:
# - Table 8: supported link width/speed/interface width/clock combinations.
# - fc_*: 2-cycle delay from fc_sel; Transmit Credits Available counts TLPs
#   written into the core and may go negative; infinite credits read 0x7f /
#   0x7ff there and 0 in the limit/consumed views (Tables 40, 41).
# - rx_np_ok: the core presents at most two more non-posted TLPs after
#   rx_np_ok drops (modelled as exactly that many when available). With
#   rx_np_req_mode (TRN_NP_FC), each cycle with rx_np_req high grants one
#   non-posted TLP and rx_np_ok is ignored. Posted and completion TLPs pass
#   held non-posted TLPs.
# - tx_cfg_gnt: core-generated TLPs (config completions, UR completions,
#   MSI) wait for tx_cfg_gnt after raising tx_cfg_req.
# - tx_err_drop: pulsed for a TLP over the supported Max_Payload_Size or a
#   streamed TLP with a tvalid gap; the TLP is discarded.
# - MSI: cfg_interrupt held until cfg_interrupt_rdy; cfg_interrupt_di bits
#   above cfg_interrupt_mmenable are masked. INTx is blocked when Interrupt
#   Disable is set. MSI-X is sent by the application as memory writes.
# - cfg_status is not supported by the core and reads 0.
# - Messages are not passed to the user interface; cfg_msg_received pulses
#   with the requester ID on cfg_msg_data.

from collections import deque

import cocotb
from cocotb.clock import Clock
from cocotb.queue import Queue
from cocotb.triggers import RisingEdge, FallingEdge, Timer, First

from cocotbext.pcie.core import Device, Endpoint, __version__
from cocotbext.pcie.core.caps import MsiCapability, MsixCapability
from cocotbext.pcie.core.utils import PcieId
from cocotbext.pcie.core.tlp import Tlp, TlpType

from .interface import Series7PcieFrame, Series7RxSource, Series7TxSink


valid_configs = [
    # speed, links, width, freq
    (1, 1,  64,  62.5e6),
    (1, 1,  64, 125.0e6),
    (1, 1,  64, 250.0e6),
    (1, 2,  64,  62.5e6),
    (1, 2,  64, 125.0e6),
    (1, 2,  64, 250.0e6),
    (1, 4,  64, 125.0e6),
    (1, 4,  64, 250.0e6),
    (1, 8,  64, 250.0e6),
    (1, 8, 128, 125.0e6),
    (1, 8, 128, 250.0e6),
    (2, 1,  64,  62.5e6),
    (2, 1,  64, 125.0e6),
    (2, 1,  64, 250.0e6),
    (2, 2,  64, 125.0e6),
    (2, 2,  64, 250.0e6),
    (2, 4,  64, 250.0e6),
    (2, 4, 128, 125.0e6),
    (2, 8, 128, 250.0e6),
]

NP_TYPES = {
    TlpType.MEM_READ, TlpType.MEM_READ_64,
    TlpType.MEM_READ_LOCKED, TlpType.MEM_READ_LOCKED_64,
    TlpType.IO_READ, TlpType.IO_WRITE,
    TlpType.FETCH_ADD, TlpType.FETCH_ADD_64,
    TlpType.SWAP, TlpType.SWAP_64,
    TlpType.CAS, TlpType.CAS_64,
}


class Series7PcieFunction(Endpoint):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)

        # PCIe capabilities
        self.register_capability(self.pm_cap, offset=0x40//4)

        self.msi_cap = MsiCapability()
        self.msi_cap.msi_64bit_address_capable = 1
        self.msi_cap.msi_per_vector_mask_capable = 0
        self.register_capability(self.msi_cap, offset=0x48//4)

        self.register_capability(self.pcie_cap, offset=0x60//4)

        self.msix_cap = MsixCapability()
        self.register_capability(self.msix_cap, offset=0x9c//4)


def bar_hit_bits(func, idx, io=False):
    """bar_hit value for a TLP matching BAR idx: two adjacent bits for a
    64-bit BAR that was given a 64-bit address, else one"""
    if not io and func.bar[idx] & 4 and idx+1 < len(func.bar) and func.bar[idx+1]:
        return 3 << idx
    return 1 << idx


def init_signal(sig, width=None, initval=None):
    if sig is None:
        return None
    if width is not None:
        assert len(sig) == width
    if initval is not None:
        sig.setimmediatevalue(initval)
    return sig


class Series7PcieDevice(Device):
    def __init__(self,
            # configuration options
            pcie_generation=None,
            pcie_link_width=None,
            user_clk_frequency=None,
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

            # RX completion buffer size (credits); placeholders, the real
            # values depend on the IP configuration
            rx_cplh_fc_limit=0x40,
            rx_cpld_fc_limit=0x2c0,

            # RX interface behaviour
            rx_straddle=True,
            rx_mid_start=0.0,

            fc_select_latency=2,
            rx_np_ok_slack=2,
            rx_np_req_mode=False,

            # signals
            # Clock and reset
            sys_clk=None,
            sys_rst_n=None,
            user_clk_out=None,
            user_reset_out=None,
            user_lnk_up=None,
            user_app_rdy=None,

            # RX interface
            rx_bus=None,
            rx_np_ok=None,
            rx_np_req=None,

            # TX interface
            tx_bus=None,
            tx_buf_av=None,
            tx_err_drop=None,
            tx_cfg_req=None,
            tx_cfg_gnt=None,

            # Flow control
            fc_ph=None,
            fc_pd=None,
            fc_nph=None,
            fc_npd=None,
            fc_cplh=None,
            fc_cpld=None,
            fc_sel=None,

            # Configuration management interface
            cfg_mgmt_do=None,
            cfg_mgmt_rd_wr_done=None,
            cfg_mgmt_di=None,
            cfg_mgmt_byte_en=None,
            cfg_mgmt_dwaddr=None,
            cfg_mgmt_wr_en=None,
            cfg_mgmt_rd_en=None,
            cfg_mgmt_wr_readonly=None,
            cfg_mgmt_wr_rw1c_as_rw=None,

            # Error reporting interface
            cfg_err_ecrc=None,
            cfg_err_ur=None,
            cfg_err_cpl_timeout=None,
            cfg_err_cpl_unexpect=None,
            cfg_err_cpl_abort=None,
            cfg_err_posted=None,
            cfg_err_cor=None,
            cfg_err_atomic_egress_blocked=None,
            cfg_err_internal_cor=None,
            cfg_err_malformed=None,
            cfg_err_mc_blocked=None,
            cfg_err_poisoned=None,
            cfg_err_norecovery=None,
            cfg_err_tlp_cpl_header=None,
            cfg_err_cpl_rdy=None,
            cfg_err_locked=None,
            cfg_err_acs=None,
            cfg_err_internal_uncor=None,

            # Interrupt interface
            cfg_interrupt=None,
            cfg_interrupt_rdy=None,
            cfg_interrupt_assert=None,
            cfg_interrupt_di=None,
            cfg_interrupt_do=None,
            cfg_interrupt_mmenable=None,
            cfg_interrupt_msienable=None,
            cfg_interrupt_msixenable=None,
            cfg_interrupt_msixfm=None,
            cfg_interrupt_stat=None,
            cfg_pciecap_interrupt_msgnum=None,

            # Configuration status
            cfg_status=None,
            cfg_command=None,
            cfg_dstatus=None,
            cfg_dcommand=None,
            cfg_lstatus=None,
            cfg_lcommand=None,
            cfg_dcommand2=None,
            cfg_bus_number=None,
            cfg_device_number=None,
            cfg_function_number=None,
            cfg_pcie_link_state=None,
            cfg_pmcsr_pme_en=None,
            cfg_pmcsr_powerstate=None,
            cfg_pmcsr_pme_status=None,
            cfg_received_func_lvl_rst=None,
            cfg_to_turnoff=None,
            cfg_turnoff_ok=None,
            cfg_trn_pending=None,
            cfg_bridge_serr_en=None,
            cfg_vc_tcvc_map=None,
            cfg_msg_received=None,
            cfg_msg_data=None,

            # Physical layer status
            pl_sel_lnk_rate=None,
            pl_sel_lnk_width=None,
            pl_ltssm_state=None,
            pl_lane_reversal_mode=None,
            pl_phy_lnk_up=None,
            pl_tx_pm_state=None,
            pl_rx_pm_state=None,
            pl_link_upcfg_cap=None,
            pl_link_gen2_cap=None,
            pl_link_partner_gen2_supported=None,
            pl_initial_link_width=None,
            pl_directed_change_done=None,
            pl_received_hot_rst=None,

            *args, **kwargs):

        super().__init__(*args, **kwargs)

        self.log.info("Xilinx 7 Series Integrated Block for PCIe (Gen2) model")
        self.log.info("cocotbext-pcie version %s", __version__)
        self.log.info("Copyright (c) 2021-2025 Alex Forencich")
        self.log.info("https://github.com/alexforencich/cocotbext-pcie")

        self.default_function = Series7PcieFunction

        self.dw = None

        self.rx_queue = Queue()

        # configuration options
        self.pcie_generation = pcie_generation
        self.pcie_link_width = pcie_link_width
        self.user_clk_frequency = user_clk_frequency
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

        self.fc_select_latency = fc_select_latency
        self.rx_np_ok_slack = rx_np_ok_slack
        self.rx_np_req_mode = rx_np_req_mode

        # credits of application TLPs written into the core but not yet sent
        # [PH, PD, NPH, NPD, CPLH, CPLD]
        self.tx_pending_fc = [0]*6

        # tx_err_drop pulses to issue
        self.tx_err_drop_pending = 0
        self.tx_err_drop_count = 0

        # received messages to report on cfg_msg_received
        self.msg_queue = []

        # RX completion buffer
        self.rx_buf_cplh_fc_limit = rx_cplh_fc_limit
        self.rx_buf_cpld_fc_limit = rx_cpld_fc_limit
        self.rx_buf_cplh_fc_count = 0
        self.rx_buf_cpld_fc_count = 0
        # completions dropped because the buffer was full (the application
        # requested more than the buffer holds)
        self.rx_buf_drop_count = 0

        # TLPs the application sent without credits (the Hard IP stalls them)
        self.tx_no_credit_count = 0

        # error reports seen on cfg_err_*
        self.cfg_err_log = []

        # INTx state
        self.intx_asserted = False

        # signals

        # Clock and reset
        self.sys_clk = init_signal(sys_clk, 1)
        self.sys_rst_n = init_signal(sys_rst_n, 1)
        self.user_clk_out = init_signal(user_clk_out, 1, 0)
        self.user_reset_out = init_signal(user_reset_out, 1, 1)
        self.user_lnk_up = init_signal(user_lnk_up, 1, 0)
        self.user_app_rdy = init_signal(user_app_rdy, 1, 0)

        # RX interface
        self.rx_source = None

        if rx_bus is not None:
            self.rx_source = Series7RxSource(rx_bus, self.user_clk_out, self.user_reset_out,
                straddle=rx_straddle, mid_start=rx_mid_start)
            self.rx_source.queue_occupancy_limit_frames = 2
            self.dw = self.rx_source.width

        self.rx_np_ok = init_signal(rx_np_ok, 1)
        self.rx_np_req = init_signal(rx_np_req, 1)

        # TX interface
        self.tx_sink = None

        if tx_bus is not None:
            self.tx_sink = Series7TxSink(tx_bus, self.user_clk_out, self.user_reset_out)
            self.tx_sink.queue_occupancy_limit_frames = 2
            self.dw = self.tx_sink.width

        self.tx_buf_av = init_signal(tx_buf_av, 6, 0)
        self.tx_err_drop = init_signal(tx_err_drop, 1, 0)
        self.tx_cfg_req = init_signal(tx_cfg_req, 1, 0)
        self.tx_cfg_gnt = init_signal(tx_cfg_gnt, 1)

        # Flow control
        self.fc_ph = init_signal(fc_ph, 8, 0)
        self.fc_pd = init_signal(fc_pd, 12, 0)
        self.fc_nph = init_signal(fc_nph, 8, 0)
        self.fc_npd = init_signal(fc_npd, 12, 0)
        self.fc_cplh = init_signal(fc_cplh, 8, 0)
        self.fc_cpld = init_signal(fc_cpld, 12, 0)
        self.fc_sel = init_signal(fc_sel, 3)

        # Configuration management interface
        self.cfg_mgmt_do = init_signal(cfg_mgmt_do, 32, 0)
        self.cfg_mgmt_rd_wr_done = init_signal(cfg_mgmt_rd_wr_done, 1, 0)
        self.cfg_mgmt_di = init_signal(cfg_mgmt_di, 32)
        self.cfg_mgmt_byte_en = init_signal(cfg_mgmt_byte_en, 4)
        self.cfg_mgmt_dwaddr = init_signal(cfg_mgmt_dwaddr, 10)
        self.cfg_mgmt_wr_en = init_signal(cfg_mgmt_wr_en, 1)
        self.cfg_mgmt_rd_en = init_signal(cfg_mgmt_rd_en, 1)
        self.cfg_mgmt_wr_readonly = init_signal(cfg_mgmt_wr_readonly, 1)
        self.cfg_mgmt_wr_rw1c_as_rw = init_signal(cfg_mgmt_wr_rw1c_as_rw, 1)

        # Error reporting interface
        self.cfg_err_sigs = {}
        for name, sig in [
                ("ecrc", cfg_err_ecrc),
                ("ur", cfg_err_ur),
                ("cpl_timeout", cfg_err_cpl_timeout),
                ("cpl_unexpect", cfg_err_cpl_unexpect),
                ("cpl_abort", cfg_err_cpl_abort),
                ("cor", cfg_err_cor),
                ("atomic_egress_blocked", cfg_err_atomic_egress_blocked),
                ("internal_cor", cfg_err_internal_cor),
                ("malformed", cfg_err_malformed),
                ("mc_blocked", cfg_err_mc_blocked),
                ("poisoned", cfg_err_poisoned),
                ("locked", cfg_err_locked),
                ("acs", cfg_err_acs),
                ("internal_uncor", cfg_err_internal_uncor)]:
            if sig is not None:
                self.cfg_err_sigs[name] = init_signal(sig, 1)
        self.cfg_err_posted = init_signal(cfg_err_posted, 1)
        self.cfg_err_norecovery = init_signal(cfg_err_norecovery, 1)
        self.cfg_err_tlp_cpl_header = init_signal(cfg_err_tlp_cpl_header, 48)
        self.cfg_err_cpl_rdy = init_signal(cfg_err_cpl_rdy, 1, 1)

        # Interrupt interface
        self.cfg_interrupt = init_signal(cfg_interrupt, 1)
        self.cfg_interrupt_rdy = init_signal(cfg_interrupt_rdy, 1, 0)
        self.cfg_interrupt_assert = init_signal(cfg_interrupt_assert, 1)
        self.cfg_interrupt_di = init_signal(cfg_interrupt_di, 8)
        self.cfg_interrupt_do = init_signal(cfg_interrupt_do, 8, 0)
        self.cfg_interrupt_mmenable = init_signal(cfg_interrupt_mmenable, 3, 0)
        self.cfg_interrupt_msienable = init_signal(cfg_interrupt_msienable, 1, 0)
        self.cfg_interrupt_msixenable = init_signal(cfg_interrupt_msixenable, 1, 0)
        self.cfg_interrupt_msixfm = init_signal(cfg_interrupt_msixfm, 1, 0)
        self.cfg_interrupt_stat = init_signal(cfg_interrupt_stat, 1)
        self.cfg_pciecap_interrupt_msgnum = init_signal(cfg_pciecap_interrupt_msgnum, 5)

        # Configuration status
        self.cfg_status = init_signal(cfg_status, 16, 0)
        self.cfg_command = init_signal(cfg_command, 16, 0)
        self.cfg_dstatus = init_signal(cfg_dstatus, 16, 0)
        self.cfg_dcommand = init_signal(cfg_dcommand, 16, 0)
        self.cfg_lstatus = init_signal(cfg_lstatus, 16, 0)
        self.cfg_lcommand = init_signal(cfg_lcommand, 16, 0)
        self.cfg_dcommand2 = init_signal(cfg_dcommand2, 16, 0)
        self.cfg_bus_number = init_signal(cfg_bus_number, 8, 0)
        self.cfg_device_number = init_signal(cfg_device_number, 5, 0)
        self.cfg_function_number = init_signal(cfg_function_number, 3, 0)
        self.cfg_pcie_link_state = init_signal(cfg_pcie_link_state, 3, 0)
        self.cfg_pmcsr_pme_en = init_signal(cfg_pmcsr_pme_en, 1, 0)
        self.cfg_pmcsr_powerstate = init_signal(cfg_pmcsr_powerstate, 2, 0)
        self.cfg_pmcsr_pme_status = init_signal(cfg_pmcsr_pme_status, 1, 0)
        self.cfg_received_func_lvl_rst = init_signal(cfg_received_func_lvl_rst, 1, 0)
        self.cfg_to_turnoff = init_signal(cfg_to_turnoff, 1, 0)
        self.cfg_turnoff_ok = init_signal(cfg_turnoff_ok, 1)
        self.cfg_trn_pending = init_signal(cfg_trn_pending, 1)
        self.cfg_bridge_serr_en = init_signal(cfg_bridge_serr_en, 1, 0)
        self.cfg_vc_tcvc_map = init_signal(cfg_vc_tcvc_map, 7, 0x7f)
        self.cfg_msg_received = init_signal(cfg_msg_received, 1, 0)
        self.cfg_msg_data = init_signal(cfg_msg_data, 16, 0)

        # Physical layer status
        self.pl_sel_lnk_rate = init_signal(pl_sel_lnk_rate, 1, 0)
        self.pl_sel_lnk_width = init_signal(pl_sel_lnk_width, 2, 0)
        self.pl_ltssm_state = init_signal(pl_ltssm_state, 6, 0)
        self.pl_lane_reversal_mode = init_signal(pl_lane_reversal_mode, 2, 0)
        self.pl_phy_lnk_up = init_signal(pl_phy_lnk_up, 1, 0)
        self.pl_tx_pm_state = init_signal(pl_tx_pm_state, 3, 0)
        self.pl_rx_pm_state = init_signal(pl_rx_pm_state, 2, 0)
        self.pl_link_upcfg_cap = init_signal(pl_link_upcfg_cap, 1, 0)
        self.pl_link_gen2_cap = init_signal(pl_link_gen2_cap, 1, 0)
        self.pl_link_partner_gen2_supported = init_signal(pl_link_partner_gen2_supported, 1, 0)
        self.pl_initial_link_width = init_signal(pl_initial_link_width, 3, 0)
        self.pl_directed_change_done = init_signal(pl_directed_change_done, 1, 0)
        self.pl_received_hot_rst = init_signal(pl_received_hot_rst, 1, 0)

        # validate parameters
        assert self.dw in {64, 128}

        # rescale clock frequency
        if self.user_clk_frequency is not None and self.user_clk_frequency < 1e6:
            self.user_clk_frequency *= 1e6

        if not self.pcie_generation or not self.pcie_link_width or not self.user_clk_frequency:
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
                if self.user_clk_frequency is not None and self.user_clk_frequency != config[3]:
                    continue

                # set the unspecified parameters
                if self.pcie_generation is None:
                    self.log.info("Setting PCIe speed to gen %d", config[0])
                    self.pcie_generation = config[0]
                if self.pcie_link_width is None:
                    self.log.info("Setting PCIe link width to x%d", config[1])
                    self.pcie_link_width = config[1]
                if self.user_clk_frequency is None:
                    self.log.info("Setting user clock frequency to %d MHz", config[3]/1e6)
                    self.user_clk_frequency = config[3]
                break

        self.log.info("Xilinx 7 Series PCIe (Gen2) core configuration:")
        self.log.info("  PCIe speed: gen %d", self.pcie_generation)
        self.log.info("  PCIe link width: x%d", self.pcie_link_width)
        self.log.info("  User clock frequency: %d MHz", self.user_clk_frequency/1e6)
        self.log.info("  AXI interface width: %d", self.dw)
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
        self.log.info("  RX straddle: %s", rx_straddle)
        self.log.info("  RX mid-beat start probability: %s", rx_mid_start)

        assert self.pcie_generation in {1, 2}
        assert self.pcie_link_width in {1, 2, 4, 8}
        assert self.user_clk_frequency in {62.5e6, 125e6, 250e6}
        assert self.max_payload_size in {128, 256, 512, 1024}

        # check for valid configuration
        config_valid = False
        for config in valid_configs:
            if self.pcie_generation != config[0]:
                continue
            if self.pcie_link_width != config[1]:
                continue
            if self.dw != config[2]:
                continue
            if self.user_clk_frequency != config[3]:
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

        if self.user_clk_out is not None:
            cocotb.start_soon(Clock(self.user_clk_out, 1e9/self.user_clk_frequency, units="ns").start())

        if self.rx_source is not None:
            cocotb.start_soon(self._run_rx_logic())
        if self.tx_sink is not None:
            cocotb.start_soon(self._run_tx_logic())
        if self.fc_sel is not None:
            cocotb.start_soon(self._run_fc_logic())
        if self.cfg_mgmt_rd_en is not None:
            cocotb.start_soon(self._run_cfg_mgmt_logic())
        if self.cfg_interrupt is not None:
            cocotb.start_soon(self._run_int_logic())
        if self.cfg_err_sigs:
            cocotb.start_soon(self._run_cfg_err_logic())
        cocotb.start_soon(self._run_status_logic())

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

                    frame = Series7PcieFrame.from_tlp(tlp)
                    frame.err_fwd = int(bool(tlp.ep))

                    # check and track buffer occupancy
                    data_fc = tlp.get_data_credits()

                    if self.rx_buf_cplh_fc_count+1 <= self.rx_buf_cplh_fc_limit and self.rx_buf_cpld_fc_count+data_fc <= self.rx_buf_cpld_fc_limit:
                        self.rx_buf_cplh_fc_count += 1
                        self.rx_buf_cpld_fc_count += data_fc
                        await self.rx_queue.put((tlp, frame))
                    else:
                        self.rx_buf_drop_count += 1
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

                    frame = Series7PcieFrame.from_tlp(tlp)
                    frame.bar_hit = bar_hit_bits(f, bar[0], io=True)
                    frame.err_fwd = int(bool(tlp.ep))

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

                    frame = Series7PcieFrame.from_tlp(tlp)
                    frame.bar_hit = bar_hit_bits(f, bar[0])
                    frame.err_fwd = int(bool(tlp.ep))

                    await self.rx_queue.put((tlp, frame))

                    tlp.release_fc()

                    return

            tlp.release_fc()

            if tlp.fmt_type in {TlpType.MEM_WRITE, TlpType.MEM_WRITE_64}:
                self.log.warning("No BAR match: memory write request did not match any BARs: %r", tlp)
                return  # no UR response for write request
            else:
                self.log.warning("No BAR match: memory read request did not match any BARs: %r", tlp)
        elif tlp.fmt_type in {TlpType.MSG_TO_RC, TlpType.MSG_ADDR, TlpType.MSG_ID,
                TlpType.MSG_BCAST, TlpType.MSG_LOCAL, TlpType.MSG_GATHER,
                TlpType.MSG_DATA_TO_RC, TlpType.MSG_DATA_ADDR, TlpType.MSG_DATA_ID,
                TlpType.MSG_DATA_BCAST, TlpType.MSG_DATA_LOCAL, TlpType.MSG_DATA_GATHER}:
            # Messages: decoded by the Hard IP and reported on cfg_msg_*,
            # not passed to the user interface (default filtering)

            tlp.release_fc()

            self.log.info("Message received (not forwarded): %r", tlp)
            self.msg_queue.append(tlp.requester_id)
            return
        else:
            tlp.release_fc()

            self.log.warning("Unsupported TLP type: %r", tlp)

        # Unsupported request
        cpl = Tlp.create_ur_completion_for_tlp(tlp, PcieId(self.bus_num, 0, 0))
        self.log.debug("UR Completion: %r", cpl)
        await self.upstream_send(cpl)

    async def upstream_send(self, tlp):
        # TLPs generated inside the Hard IP (config completions, MSI writes,
        # UR completions) wait for tx_cfg_gnt
        if self.tx_cfg_req is not None and self.tx_cfg_gnt is not None:
            clock_edge_event = RisingEdge(self.user_clk_out)
            self.tx_cfg_req.value = 1
            await clock_edge_event
            while not int(self.tx_cfg_gnt.value):
                await clock_edge_event
            self.tx_cfg_req.value = 0
        await super().upstream_send(tlp)

    async def _app_send(self, tlp):
        # TLPs from the application
        fc_state = self.upstream_port.fc_state[0]
        if not fc_state.tx_tlp_has_credit(tlp):
            # the Hard IP holds the TLP until credits arrive
            self.tx_no_credit_count += 1
            self.log.warning("Application sent TLP without credits, stalling: %r", tlp)
        await super().upstream_send(tlp)

    async def _run_reset(self):
        clock_edge_event = RisingEdge(self.user_clk_out)

        while True:
            await clock_edge_event
            await clock_edge_event

            if self.user_reset_out is not None:
                self.user_reset_out.value = 1
            if self.user_lnk_up is not None:
                self.user_lnk_up.value = 0
            if self.user_app_rdy is not None:
                self.user_app_rdy.value = 0
            if self.pl_phy_lnk_up is not None:
                self.pl_phy_lnk_up.value = 0

            if self.sys_rst_n is not None:
                if not self.sys_rst_n.value:
                    await RisingEdge(self.sys_rst_n)
                await First(FallingEdge(self.sys_rst_n), Timer(100, 'ns'))
                await First(FallingEdge(self.sys_rst_n), RisingEdge(self.user_clk_out))
                if not self.sys_rst_n.value:
                    continue
            else:
                await Timer(100, 'ns')
                await clock_edge_event

            if self.user_reset_out is not None:
                self.user_reset_out.value = 0
            if self.user_lnk_up is not None:
                self.user_lnk_up.value = 1
            if self.user_app_rdy is not None:
                self.user_app_rdy.value = 1
            if self.pl_phy_lnk_up is not None:
                self.pl_phy_lnk_up.value = 1

            if self.sys_rst_n is not None:
                await FallingEdge(self.sys_rst_n)
            else:
                return

    async def _run_rx_logic(self):
        clock_edge_event = RisingEdge(self.user_clk_out)

        np_hold = deque()
        np_allowance = self.rx_np_ok_slack
        np_credits = 0

        # rx_np_ok/rx_np_req are sampled on clock edges (undriven at time 0)
        await clock_edge_event

        while True:
            # non-posted gating
            if self.rx_np_req_mode:
                np_ok = np_credits > 0
            elif self.rx_np_ok is None or int(self.rx_np_ok.value):
                np_allowance = self.rx_np_ok_slack
                np_ok = True
            else:
                np_ok = np_allowance > 0

            item = None
            if np_hold and np_ok:
                item = np_hold.popleft()
            elif not self.rx_queue.empty():
                tlp, frame = self.rx_queue.get_nowait()
                if tlp.fmt_type in NP_TYPES and (np_hold or not np_ok):
                    # posted requests and completions pass held non-posted
                    # requests; held ones go first once allowed
                    np_hold.append((tlp, frame))
                    continue
                item = (tlp, frame)

            if item is not None:
                tlp, frame = item
                if tlp.fmt_type in NP_TYPES:
                    if self.rx_np_req_mode:
                        np_credits -= 1
                    elif self.rx_np_ok is not None and not int(self.rx_np_ok.value):
                        np_allowance -= 1
                await self.rx_source.send(frame)

                if tlp.fmt_type in {TlpType.CPL, TlpType.CPL_DATA, TlpType.CPL_LOCKED, TlpType.CPL_LOCKED_DATA}:
                    self.rx_buf_cplh_fc_count = max(self.rx_buf_cplh_fc_count-1, 0)
                    self.rx_buf_cpld_fc_count = max(self.rx_buf_cpld_fc_count-tlp.get_data_credits(), 0)
                continue

            await clock_edge_event
            if self.rx_np_req_mode and self.rx_np_req is not None and int(self.rx_np_req.value):
                np_credits += 1

    async def _run_tx_logic(self):
        while True:
            frame = await self.tx_sink.recv()
            tlp = frame.to_tlp()

            if tlp.has_data() and tlp.get_payload_size() > self.max_payload_size:
                # over the supported Max_Payload_Size: discarded
                self.log.warning("TLP over Max_Payload_Size (%d), discarding: %r", self.max_payload_size, tlp)
                self.tx_err_drop_pending += 1
                continue

            if frame.err_fwd:
                tlp.ep = True

            # written into the core: counts against Transmit Credits Available
            fc = tlp.get_fc_type().value
            hdr_fc = 1
            data_fc = tlp.get_data_credits() if tlp.has_data() else 0
            self.tx_pending_fc[2*fc] += hdr_fc
            self.tx_pending_fc[2*fc+1] += data_fc

            await self._app_send(tlp)

            self.tx_pending_fc[2*fc] -= hdr_fc
            self.tx_pending_fc[2*fc+1] -= data_fc

    def _fc_values(self, sel):
        fc_state = self.upstream_port.fc_state[0]
        types = [fc_state.ph, fc_state.pd, fc_state.nph, fc_state.npd, fc_state.cplh, fc_state.cpld]
        masks = [0xff, 0xfff]*3
        vals = []

        for k, st in enumerate(types):
            mask = masks[k]
            if sel == 0:
                # receive buffer available space
                if k == 4:
                    v = self.rx_buf_cplh_fc_limit - self.rx_buf_cplh_fc_count
                elif k == 5:
                    v = self.rx_buf_cpld_fc_limit - self.rx_buf_cpld_fc_count
                else:
                    v = min(st.rx_credits_available, mask >> 1)
            elif sel == 1:
                # receive credits granted to the link partner
                v = st.rx_credits_allocated
            elif sel == 2:
                # receive credits consumed
                v = st.rx_credits_received
            elif sel == 4:
                # transmit credits available: limit - consumed - credits of
                # TLPs written into the core but not yet sent; may be
                # negative; infinite reads as the maximum positive value
                if st.tx_is_infinite():
                    v = mask >> 1
                else:
                    v = st.tx_credits_available - self.tx_pending_fc[k]
                    v = max(min(v, mask >> 1), -((mask >> 1) + 1))
            elif sel == 5:
                # transmit credit limit
                v = 0 if st.tx_is_infinite() else st.tx_credit_limit
            elif sel == 6:
                # transmit credits consumed
                v = 0 if st.tx_is_infinite() else st.tx_credits_consumed
            else:
                v = 0
            vals.append(v & mask)

        return vals

    async def _run_fc_logic(self):
        clock_edge_event = RisingEdge(self.user_clk_out)

        # outputs are driven after the edge on which fc_sel is read, which
        # is one register stage already
        sel_delay = deque([0]*max(self.fc_select_latency-1, 0))

        while True:
            await clock_edge_event

            sel_delay.append(int(self.fc_sel.value))
            sel = sel_delay.popleft()

            vals = self._fc_values(sel)
            for sig, v in zip([self.fc_ph, self.fc_pd, self.fc_nph, self.fc_npd, self.fc_cplh, self.fc_cpld], vals):
                if sig is not None:
                    sig.value = v

            if self.tx_buf_av is not None:
                self.tx_buf_av.value = 0x1f if not self.tx_sink.full() else 0

            # tx_err_drop: one pulse per discarded TLP
            drops = self.tx_sink.err_drop_count if self.tx_sink is not None else 0
            if drops != self.tx_err_drop_count:
                self.tx_err_drop_pending += drops - self.tx_err_drop_count
                self.tx_err_drop_count = drops
            if self.tx_err_drop is not None:
                if self.tx_err_drop_pending and not int(self.tx_err_drop.value):
                    self.tx_err_drop.value = 1
                    self.tx_err_drop_pending -= 1
                else:
                    self.tx_err_drop.value = 0

    async def _run_cfg_mgmt_logic(self):
        clock_edge_event = RisingEdge(self.user_clk_out)

        while True:
            await clock_edge_event

            if self.cfg_mgmt_rd_wr_done.value:
                self.cfg_mgmt_rd_wr_done.value = 0
                continue

            rd_en = int(self.cfg_mgmt_rd_en.value)
            wr_en = int(self.cfg_mgmt_wr_en.value) if self.cfg_mgmt_wr_en is not None else 0

            if rd_en or wr_en:
                reg_num = int(self.cfg_mgmt_dwaddr.value)
                for k in range(3):
                    await clock_edge_event
                if rd_en:
                    self.cfg_mgmt_do.value = await self.functions[0].read_config_register(reg_num)
                else:
                    write_data = int(self.cfg_mgmt_di.value)
                    byte_en = int(self.cfg_mgmt_byte_en.value)
                    await self.functions[0].write_config_register(reg_num, write_data, byte_en)
                self.cfg_mgmt_rd_wr_done.value = 1

    async def _run_int_logic(self):
        clock_edge_event = RisingEdge(self.user_clk_out)

        while True:
            await clock_edge_event

            if self.cfg_interrupt_rdy is not None and self.cfg_interrupt_rdy.value:
                # handshake done in the previous cycle
                self.cfg_interrupt_rdy.value = 0
                continue

            if not int(self.cfg_interrupt.value):
                continue

            func = self.functions[0]
            di = int(self.cfg_interrupt_di.value) if self.cfg_interrupt_di is not None else 0

            if func.msi_cap in func.capabilities.list and func.msi_cap.msi_enable:
                mme = func.msi_cap.msi_multiple_message_enable
                number = di & (2**mme-1)
                await func.msi_cap.issue_msi_interrupt(number)
            elif func.msix_cap in func.capabilities.list and func.msix_cap.msix_enable:
                self.log.warning("cfg_interrupt asserted with MSI-X enabled; MSI-X messages are sent by the application")
            else:
                asserted = int(self.cfg_interrupt_assert.value) if self.cfg_interrupt_assert is not None else 1
                if func.interrupt_disable:
                    self.log.info("Legacy interrupt %s blocked (Interrupt Disable set)", "assert" if asserted else "deassert")
                else:
                    self.intx_asserted = bool(asserted)
                    self.log.info("Legacy interrupt %s", "assert" if asserted else "deassert")

            if self.cfg_interrupt_rdy is not None:
                self.cfg_interrupt_rdy.value = 1

    async def _run_cfg_err_logic(self):
        clock_edge_event = RisingEdge(self.user_clk_out)

        while True:
            await clock_edge_event

            for name, sig in self.cfg_err_sigs.items():
                if int(sig.value):
                    hdr = int(self.cfg_err_tlp_cpl_header.value) if self.cfg_err_tlp_cpl_header is not None else 0
                    posted = int(self.cfg_err_posted.value) if self.cfg_err_posted is not None else 0
                    self.log.warning("cfg_err_%s reported (posted=%d, tlp_cpl_header=0x%012x)", name, posted, hdr)
                    self.cfg_err_log.append(name)

    async def _run_status_logic(self):
        clock_edge_event = RisingEdge(self.user_clk_out)

        while True:
            await clock_edge_event

            func = self.functions[0]

            cmd_sts = await func.read_config_register(1)
            dev = await func.pcie_cap.read_register(2)
            link = await func.pcie_cap.read_register(4)
            dev2 = await func.pcie_cap.read_register(10)
            pmcsr = await func.pm_cap.read_register(1)

            if self.cfg_command is not None:
                self.cfg_command.value = cmd_sts & 0xffff
            if self.cfg_status is not None:
                # not supported by the core (PG054 Table 14)
                self.cfg_status.value = 0
            if self.cfg_dcommand is not None:
                self.cfg_dcommand.value = dev & 0xffff
            if self.cfg_dstatus is not None:
                self.cfg_dstatus.value = (dev >> 16) & 0xffff
            if self.cfg_lcommand is not None:
                self.cfg_lcommand.value = link & 0xffff
            if self.cfg_lstatus is not None:
                self.cfg_lstatus.value = (link >> 16) & 0xffff
            if self.cfg_dcommand2 is not None:
                self.cfg_dcommand2.value = dev2 & 0xffff

            if self.cfg_msg_received is not None:
                if self.msg_queue and not int(self.cfg_msg_received.value):
                    rid = self.msg_queue.pop(0)
                    self.cfg_msg_received.value = 1
                    if self.cfg_msg_data is not None:
                        self.cfg_msg_data.value = int(rid)
                else:
                    self.cfg_msg_received.value = 0

            if self.cfg_bus_number is not None:
                self.cfg_bus_number.value = func.pcie_id.bus & 0xff
            if self.cfg_device_number is not None:
                self.cfg_device_number.value = func.pcie_id.device & 0x1f
            if self.cfg_function_number is not None:
                self.cfg_function_number.value = func.pcie_id.function & 0x7

            if self.cfg_pmcsr_powerstate is not None:
                self.cfg_pmcsr_powerstate.value = pmcsr & 0x3
            if self.cfg_pmcsr_pme_en is not None:
                self.cfg_pmcsr_pme_en.value = (pmcsr >> 8) & 1
            if self.cfg_pmcsr_pme_status is not None:
                self.cfg_pmcsr_pme_status.value = (pmcsr >> 15) & 1

            msi_en = func.msi_cap in func.capabilities.list and func.msi_cap.msi_enable
            if self.cfg_interrupt_msienable is not None:
                self.cfg_interrupt_msienable.value = int(bool(msi_en))
            if self.cfg_interrupt_mmenable is not None:
                self.cfg_interrupt_mmenable.value = func.msi_cap.msi_multiple_message_enable if msi_en else 0
            if self.cfg_interrupt_do is not None:
                self.cfg_interrupt_do.value = func.msi_cap.msi_message_data & 0xff if msi_en else 0

            msix_present = func.msix_cap in func.capabilities.list
            if self.cfg_interrupt_msixenable is not None:
                self.cfg_interrupt_msixenable.value = int(bool(msix_present and func.msix_cap.msix_enable))
            if self.cfg_interrupt_msixfm is not None:
                self.cfg_interrupt_msixfm.value = int(bool(msix_present and func.msix_cap.msix_function_mask))

            link_up = self.user_lnk_up is None or int(self.user_lnk_up.value)

            if self.pl_sel_lnk_rate is not None:
                self.pl_sel_lnk_rate.value = 1 if func.pcie_cap.current_link_speed >= 2 else 0
            if self.pl_sel_lnk_width is not None:
                width = func.pcie_cap.negotiated_link_width
                self.pl_sel_lnk_width.value = {1: 0, 2: 1, 4: 2, 8: 3}.get(width, 0)
            if self.pl_ltssm_state is not None:
                self.pl_ltssm_state.value = 0x16 if link_up else 0
            if self.pl_link_gen2_cap is not None:
                self.pl_link_gen2_cap.value = int(self.pcie_generation >= 2)
            if self.pl_link_partner_gen2_supported is not None:
                self.pl_link_partner_gen2_supported.value = int(func.pcie_cap.current_link_speed >= 2)
            if self.pl_link_upcfg_cap is not None:
                self.pl_link_upcfg_cap.value = 1
            if self.pl_initial_link_width is not None:
                width = func.pcie_cap.negotiated_link_width
                self.pl_initial_link_width.value = {1: 1, 2: 2, 4: 3, 8: 4}.get(width, 0)
