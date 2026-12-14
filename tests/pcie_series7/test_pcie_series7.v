/*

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

*/

// Language: Verilog 2001

`resetall
`timescale 1ns / 1ns
`default_nettype none

/*
 * Xilinx 7 Series PCIe (Gen2) model test module
 *
 * No logic: the model drives the Hard IP outputs, the testbench drives the
 * user-side inputs.
 */
module test_pcie_series7 #
(
    parameter DATA_WIDTH = 128,
    parameter KEEP_WIDTH = DATA_WIDTH/8
)
(
    input  wire                   sys_clk,
    input  wire                   sys_rst_n,
    input  wire                   user_clk_out,
    input  wire                   user_reset_out,
    input  wire                   user_lnk_up,
    input  wire                   user_app_rdy,

    input  wire [DATA_WIDTH-1:0]  m_axis_rx_tdata,
    input  wire [KEEP_WIDTH-1:0]  m_axis_rx_tkeep,
    input  wire                   m_axis_rx_tlast,
    input  wire                   m_axis_rx_tvalid,
    input  wire                   m_axis_rx_tready,
    input  wire [21:0]            m_axis_rx_tuser,
    input  wire                   rx_np_ok,
    input  wire                   rx_np_req,

    input  wire [DATA_WIDTH-1:0]  s_axis_tx_tdata,
    input  wire [KEEP_WIDTH-1:0]  s_axis_tx_tkeep,
    input  wire                   s_axis_tx_tlast,
    input  wire                   s_axis_tx_tvalid,
    input  wire                   s_axis_tx_tready,
    input  wire [3:0]             s_axis_tx_tuser,
    input  wire [5:0]             tx_buf_av,
    input  wire                   tx_err_drop,
    input  wire                   tx_cfg_req,
    input  wire                   tx_cfg_gnt,

    input  wire [7:0]             fc_ph,
    input  wire [11:0]            fc_pd,
    input  wire [7:0]             fc_nph,
    input  wire [11:0]            fc_npd,
    input  wire [7:0]             fc_cplh,
    input  wire [11:0]            fc_cpld,
    input  wire [2:0]             fc_sel,

    input  wire [31:0]            cfg_mgmt_do,
    input  wire                   cfg_mgmt_rd_wr_done,
    input  wire [31:0]            cfg_mgmt_di,
    input  wire [3:0]             cfg_mgmt_byte_en,
    input  wire [9:0]             cfg_mgmt_dwaddr,
    input  wire                   cfg_mgmt_wr_en,
    input  wire                   cfg_mgmt_rd_en,
    input  wire                   cfg_mgmt_wr_readonly,
    input  wire                   cfg_mgmt_wr_rw1c_as_rw,

    input  wire                   cfg_err_ecrc,
    input  wire                   cfg_err_ur,
    input  wire                   cfg_err_cpl_timeout,
    input  wire                   cfg_err_cpl_unexpect,
    input  wire                   cfg_err_cpl_abort,
    input  wire                   cfg_err_posted,
    input  wire                   cfg_err_cor,
    input  wire                   cfg_err_atomic_egress_blocked,
    input  wire                   cfg_err_internal_cor,
    input  wire                   cfg_err_malformed,
    input  wire                   cfg_err_mc_blocked,
    input  wire                   cfg_err_poisoned,
    input  wire                   cfg_err_norecovery,
    input  wire [47:0]            cfg_err_tlp_cpl_header,
    input  wire                   cfg_err_cpl_rdy,
    input  wire                   cfg_err_locked,
    input  wire                   cfg_err_acs,
    input  wire                   cfg_err_internal_uncor,

    input  wire                   cfg_interrupt,
    input  wire                   cfg_interrupt_rdy,
    input  wire                   cfg_interrupt_assert,
    input  wire [7:0]             cfg_interrupt_di,
    input  wire [7:0]             cfg_interrupt_do,
    input  wire [2:0]             cfg_interrupt_mmenable,
    input  wire                   cfg_interrupt_msienable,
    input  wire                   cfg_interrupt_msixenable,
    input  wire                   cfg_interrupt_msixfm,
    input  wire                   cfg_interrupt_stat,
    input  wire [4:0]             cfg_pciecap_interrupt_msgnum,

    input  wire [15:0]            cfg_status,
    input  wire [15:0]            cfg_command,
    input  wire [15:0]            cfg_dstatus,
    input  wire [15:0]            cfg_dcommand,
    input  wire [15:0]            cfg_lstatus,
    input  wire [15:0]            cfg_lcommand,
    input  wire [15:0]            cfg_dcommand2,
    input  wire [7:0]             cfg_bus_number,
    input  wire [4:0]             cfg_device_number,
    input  wire [2:0]             cfg_function_number,
    input  wire [2:0]             cfg_pcie_link_state,
    input  wire                   cfg_pmcsr_pme_en,
    input  wire [1:0]             cfg_pmcsr_powerstate,
    input  wire                   cfg_pmcsr_pme_status,
    input  wire                   cfg_received_func_lvl_rst,
    input  wire                   cfg_to_turnoff,
    input  wire                   cfg_turnoff_ok,
    input  wire                   cfg_trn_pending,
    input  wire                   cfg_bridge_serr_en,
    input  wire [6:0]             cfg_vc_tcvc_map,
    input  wire                   cfg_msg_received,
    input  wire [15:0]            cfg_msg_data,

    input  wire                   pl_sel_lnk_rate,
    input  wire [1:0]             pl_sel_lnk_width,
    input  wire [5:0]             pl_ltssm_state,
    input  wire [1:0]             pl_lane_reversal_mode,
    input  wire                   pl_phy_lnk_up,
    input  wire [2:0]             pl_tx_pm_state,
    input  wire [1:0]             pl_rx_pm_state,
    input  wire                   pl_link_upcfg_cap,
    input  wire                   pl_link_gen2_cap,
    input  wire                   pl_link_partner_gen2_supported,
    input  wire [2:0]             pl_initial_link_width,
    input  wire                   pl_directed_change_done,
    input  wire                   pl_received_hot_rst
);

endmodule

`resetall
