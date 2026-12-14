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
 * Xilinx 7 Series PCIe AXI4-Stream interface model loopback test module
 *
 * rx_in_* (driven by Series7RxSource) is looped to rx_out_* (monitored by
 * Series7RxSink); tx_in_* (driven by Series7TxSource) is looped to
 * tx_out_* (monitored by Series7TxSink).
 */
module test_pcie_series7_interface #
(
    parameter DATA_WIDTH = 128,
    parameter KEEP_WIDTH = DATA_WIDTH/8
)
(
    input  wire                   clk,
    input  wire                   rst,

    input  wire [DATA_WIDTH-1:0]  rx_in_tdata,
    input  wire [KEEP_WIDTH-1:0]  rx_in_tkeep,
    input  wire                   rx_in_tlast,
    input  wire                   rx_in_tvalid,
    output wire                   rx_in_tready,
    input  wire [21:0]            rx_in_tuser,

    output wire [DATA_WIDTH-1:0]  rx_out_tdata,
    output wire [KEEP_WIDTH-1:0]  rx_out_tkeep,
    output wire                   rx_out_tlast,
    output wire                   rx_out_tvalid,
    input  wire                   rx_out_tready,
    output wire [21:0]            rx_out_tuser,

    input  wire [DATA_WIDTH-1:0]  tx_in_tdata,
    input  wire [KEEP_WIDTH-1:0]  tx_in_tkeep,
    input  wire                   tx_in_tlast,
    input  wire                   tx_in_tvalid,
    output wire                   tx_in_tready,
    input  wire [3:0]             tx_in_tuser,

    output wire [DATA_WIDTH-1:0]  tx_out_tdata,
    output wire [KEEP_WIDTH-1:0]  tx_out_tkeep,
    output wire                   tx_out_tlast,
    output wire                   tx_out_tvalid,
    input  wire                   tx_out_tready,
    output wire [3:0]             tx_out_tuser
);

assign rx_out_tdata = rx_in_tdata;
assign rx_out_tkeep = rx_in_tkeep;
assign rx_out_tlast = rx_in_tlast;
assign rx_out_tvalid = rx_in_tvalid;
assign rx_in_tready = rx_out_tready;
assign rx_out_tuser = rx_in_tuser;

assign tx_out_tdata = tx_in_tdata;
assign tx_out_tkeep = tx_in_tkeep;
assign tx_out_tlast = tx_in_tlast;
assign tx_out_tvalid = tx_in_tvalid;
assign tx_in_tready = tx_out_tready;
assign tx_out_tuser = tx_in_tuser;

endmodule

`resetall
