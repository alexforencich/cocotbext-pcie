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
 * Intel Arria 10 Avalon-ST interface model loopback test module
 *
 * rx_st_* is driven by A10PcieSource, tx_st_* is monitored by A10PcieSink.
 */
module test_pcie_a10_interface #
(
    parameter SOP_WIDTH = 1
)
(
    input  wire                  clk,
    input  wire                  rst,

    input  wire [255:0]          rx_st_data,
    input  wire [1:0]            rx_st_empty,
    input  wire [SOP_WIDTH-1:0]  rx_st_sop,
    input  wire [SOP_WIDTH-1:0]  rx_st_eop,
    input  wire                  rx_st_valid,
    output wire                  rx_st_ready,
    input  wire [7:0]            rx_st_bar,
    input  wire                  rx_st_err,
    input  wire [31:0]           rx_st_parity,

    output wire [255:0]          tx_st_data,
    output wire [1:0]            tx_st_empty,
    output wire [SOP_WIDTH-1:0]  tx_st_sop,
    output wire [SOP_WIDTH-1:0]  tx_st_eop,
    output wire                  tx_st_valid,
    input  wire                  tx_st_ready,
    output wire                  tx_st_err,
    output wire [31:0]           tx_st_parity
);

assign tx_st_data = rx_st_data;
assign tx_st_empty = rx_st_empty;
assign tx_st_sop = rx_st_sop;
assign tx_st_eop = rx_st_eop;
assign tx_st_valid = rx_st_valid;
assign rx_st_ready = tx_st_ready;
assign tx_st_err = rx_st_err;
assign tx_st_parity = rx_st_parity;

endmodule

`resetall
