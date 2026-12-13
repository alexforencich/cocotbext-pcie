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

# Model of the Stratix V Avalon-ST TX credit interface (UG-01097, Avalon-ST
# TX component specific signals).
#
# The Hard IP shows all three credit types in parallel:
#   tx_cons_cred_sel    in   0 = credit limit (CL), 1 = consumed counter (CC)
#   tx_cred_hdrfcp      out  8 bits, posted
#   tx_cred_hdrfcnp     out  8 bits, non-posted
#   tx_cred_hdrfccp     out  8 bits, completion
#   tx_cred_datafcp     out  12 bits, posted
#   tx_cred_datafcnp    out  12 bits, non-posted
#   tx_cred_datafccp    out  12 bits, completion
#   tx_cred_fcinfinite  out  [5] PH [4] PD [3] NPH [2] NPD [1] CPLH [0] CPLD
#   tx_cred_fchipcons   out  same bit order, one pulse per credit consumed by
#                            a TLP the Hard IP itself sends
# Outputs follow tx_cons_cred_sel with exactly SELECT_LATENCY clocks. The
# real latency is not known (not in the guide, hidden in the hard block);
# the Arria 10 select latency is assumed.
#
# CL semantics follow Intel's own Stratix V Avalon-MM bridge
# (available = limit - consumed, modulo the counter width).

import logging

import cocotb
from cocotb.triggers import RisingEdge



FC_P = 0
FC_NP = 1
FC_CPL = 2

FC_NAMES = ["P", "NP", "CPL"]

HDR_MOD = 2**8
DATA_MOD = 2**12

SELECT_LATENCY = 2


def tlp_credits(tlp):
    """(credit type, header credits, data credits) consumed by a TLP"""
    fc = tlp.get_fc_type().value
    data = tlp.get_data_credits() if tlp.has_data() else 0
    return fc, 1, data


class S5TxCreditPort:
    """Drives the Stratix V TX credit interface and checks that the
    application never sends a TLP without credits.

    The Hard IP itself enforces flow control and deasserts tx_st_ready
    instead of sending such a TLP (as on Arria 10). For
    the application this still matters: a TLP without credits at the head
    of a shared TX FIFO blocks everything behind it, including
    completions, which can hang the system. The check therefore asserts
    that the adapter's own gating never lets that happen.

    initial: dict type -> (header credits, data credits) advertised by the
    link partner; 0 means infinite (as in PCIe InitFC).
    """

    def __init__(self, dut, clock, reset=None, prefix="tx_", initial=None, select_latency=SELECT_LATENCY):
        self.clock = clock
        self.select_latency = select_latency
        self.reset = reset
        self.log = logging.getLogger(f"cocotb.{dut._name}.{prefix}cred")

        self.cons_sel = getattr(dut, f"{prefix}cons_cred_sel")
        self.hdr_fc = [getattr(dut, f"{prefix}cred_hdrfc{t}") for t in ("p", "np", "cp")]
        self.data_fc = [getattr(dut, f"{prefix}cred_datafc{t}") for t in ("p", "np", "cp")]
        self.infinite = getattr(dut, f"{prefix}cred_fcinfinite")
        self.hip_cons = getattr(dut, f"{prefix}cred_fchipcons", None)

        for sig in self.hdr_fc + self.data_fc:
            sig.setimmediatevalue(0)
        self.infinite.setimmediatevalue(0)
        if self.hip_cons is not None:
            self.hip_cons.setimmediatevalue(0)

        if initial is None:
            initial = {FC_P: (0, 0), FC_NP: (0, 0), FC_CPL: (0, 0)}
        self.set_initial(initial)

        self._hip_cons_pending = 0

        cocotb.start_soon(self._run())

    def set_initial(self, initial):
        """Set link partner advertised credits and reset all counters"""
        self.hdr_inf = [initial[k][0] == 0 for k in range(3)]
        self.data_inf = [initial[k][1] == 0 for k in range(3)]
        self.hdr_cl = [initial[k][0] % HDR_MOD for k in range(3)]
        self.data_cl = [initial[k][1] % DATA_MOD for k in range(3)]
        self.hdr_cc = [0]*3
        self.data_cc = [0]*3
        # credits consumed but not yet returned, for release()
        self.hdr_out = [0]*3
        self.data_out = [0]*3
        # totals, for tests
        self.hdr_total = [0]*3
        self.data_total = [0]*3

    def infinite_bits(self):
        val = 0
        for k in range(3):
            if self.hdr_inf[k]:
                val |= 1 << (5-2*k)
            if self.data_inf[k]:
                val |= 1 << (4-2*k)
        return val

    def hdr_available(self, fc):
        return (self.hdr_cl[fc] - self.hdr_cc[fc]) % HDR_MOD

    def data_available(self, fc):
        return (self.data_cl[fc] - self.data_cc[fc]) % DATA_MOD

    def consume(self, fc, hdr, data, source="app"):
        """A TLP goes out on the link; check and consume credits"""
        if not self.hdr_inf[fc]:
            avail = self.hdr_available(fc)
            assert hdr <= avail and avail <= HDR_MOD//2, \
                f"TLP without credits ({source}): {FC_NAMES[fc]} header, need {hdr}, available {avail}; the Hard IP would stall"
            self.hdr_cc[fc] = (self.hdr_cc[fc] + hdr) % HDR_MOD
            self.hdr_out[fc] += hdr
        if not self.data_inf[fc] and data:
            avail = self.data_available(fc)
            assert data <= avail and avail <= DATA_MOD//2, \
                f"TLP without credits ({source}): {FC_NAMES[fc]} data, need {data}, available {avail}; the Hard IP would stall"
            self.data_cc[fc] = (self.data_cc[fc] + data) % DATA_MOD
            self.data_out[fc] += data
        self.hdr_total[fc] += hdr
        self.data_total[fc] += data

    def consume_tlp(self, tlp):
        fc, hdr, data = tlp_credits(tlp)
        self.consume(fc, hdr, data)

    def release(self, fc, hdr=None, data=None):
        """Link partner returns credits (UpdateFC); default: all outstanding"""
        hdr = self.hdr_out[fc] if hdr is None else min(hdr, self.hdr_out[fc])
        data = self.data_out[fc] if data is None else min(data, self.data_out[fc])
        self.hdr_out[fc] -= hdr
        self.data_out[fc] -= data
        self.hdr_cl[fc] = (self.hdr_cl[fc] + hdr) % HDR_MOD
        self.data_cl[fc] = (self.data_cl[fc] + data) % DATA_MOD

    def release_all(self):
        for fc in range(3):
            self.release(fc)

    def hip_send(self, fc, hdr=1, data=0):
        """The Hard IP sends a TLP of its own (e.g. a config completion):
        consumes link credits and pulses tx_cred_fchipcons"""
        self.consume(fc, hdr, data, source="hip")
        bits = 0
        if hdr and not self.hdr_inf[fc]:
            bits |= 1 << (5-2*fc)
        if data and not self.data_inf[fc]:
            bits |= 1 << (4-2*fc)
        # one pulse per credit is assumed; send one header and one data
        # credit per pulse, so only 1-credit TLPs are modelled exactly
        assert hdr <= 1 and data <= 1, "hip_send models single-credit TLPs only"
        self._hip_cons_pending |= bits

    async def _run(self):
        clock_edge_event = RisingEdge(self.clock)
        # outputs are driven after the edge on which the select is read,
        # which is one register stage already
        cons_delay = [0]*(self.select_latency-1)

        while True:
            await clock_edge_event

            cons = int(self.cons_sel.value)

            cons_delay.append(cons)
            cons = cons_delay.pop(0)

            for fc in range(3):
                if cons:
                    self.hdr_fc[fc].value = self.hdr_cc[fc]
                    self.data_fc[fc].value = self.data_cc[fc]
                else:
                    self.hdr_fc[fc].value = self.hdr_cl[fc]
                    self.data_fc[fc].value = self.data_cl[fc]

            self.infinite.value = self.infinite_bits()

            if self.hip_cons is not None:
                self.hip_cons.value = self._hip_cons_pending
            self._hip_cons_pending = 0
