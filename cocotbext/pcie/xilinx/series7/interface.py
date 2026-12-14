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

# Xilinx 7 Series Integrated Block for PCI Express (pcie_7x, Gen2), AXI4-Stream
# user interface, 64-bit or 128-bit.
#
# Interface facts come from PG054 v3.3 (December 2024) and the pcie_7x v3.3
# IP source shipped with Vivado (axi_basic_rx_pipeline/_null_gen,
# axi_basic_tx_pipeline/_thrtl_ctl and the PIO example design):
#
# - One RX stream (m_axis_rx) and one TX stream (s_axis_tx) carrying complete
#   TLPs: requests, completions and messages are not split up.
# - The header is in the data stream as 3 or 4 header DWs (fmt/type in bits
#   [31:24] of DW0); the payload follows the last header DW directly, with no
#   qword alignment pad (PG054 Tables 31-34, Figures 45, 46, 50).
# - DW k of a beat is tdata[32*k+31:32*k]. Within a payload DW, byte 0 of the
#   payload is bits [31:24] (PIO example: wr_be[0] selects wr_data[31:24]).
#   A TLP therefore maps onto the bus as consecutive big-endian DWs of its
#   byte stream, header and payload alike.
# - RX tuser[21:0]:
#     [0]     ecrc_err, asserted at the EOF of the affected TLP
#     [1]     err_fwd, asserted for the whole TLP
#     [9:2]   bar_hit[7:0] (bit k = BAR k, bit 6 = expansion ROM, bit 7
#             reserved), asserted for the whole TLP; undefined for TLPs other
#             than memory and I/O requests (0 here). A 64-bit BAR sets two
#             adjacent bits, or one if it was given a 32-bit address.
#     [14:10] is_sof: bit 4 = SOF present, bits 3:0 = byte position (0 or 8)
#     [21:17] is_eof: bit 4 = EOF present, bits 3:0 = byte position of the
#             last byte (3, 7, 11 or 15); only bit 4 is defined without EOF
#             (5'b0xxxx; 0 is driven here)
#   On the 128-bit interface a TLP may start at byte 8 (DW2): in the beat in
#   which the previous TLP ends at DW0 or DW1 (straddle, Table 34, Figure
#   50), or in a beat whose lower QWORD is empty (Table 32 note 3). In a
#   straddled beat err_fwd applies to the TLP that begins. tlast is tied to 0
#   and tkeep to all ones. On the 64-bit interface every TLP starts at DW0,
#   tlast marks the last beat and tkeep is 0x0f or 0xff.
# - TX tuser[3:0] = {src_dsc, str, err_fwd, ecrc_gen}. Every TLP starts at
#   DW0, tkeep marks the valid DWs of the last beat (0x000f, 0x00ff, 0x0fff,
#   0xffff), tlast marks the last beat. The core deasserts tready only
#   between TLPs: once it accepts the SOF beat it takes the whole TLP.
#   tvalid may drop inside a TLP unless str is set. src_dsc must not be
#   asserted on the first beat; tlast with it is optional. err_fwd may be
#   asserted on any beat. A streamed TLP with a tvalid gap, or a TLP over
#   MPS, is dropped and tx_err_drop pulsed.
#
# Not defined in PG054 (behaviour chosen here):
# - bar_hit in a straddled beat: the TLP that begins, as for err_fwd.
# - How often the core starts a TLP at byte 8 of an otherwise idle beat
#   (mid_start option, off by default; turn it on in adapter tests).
# - A src_dsc beat without tlast is taken as the end of the TLP.
# - Length 0 (1024 DW) is not supported by the Hard IP (null_gen comment);
#   it is accepted here.

import logging
import random
import struct

import cocotb
from cocotb.queue import Queue, QueueFull
from cocotb.triggers import RisingEdge, Timer, First, Event
from cocotb_bus.bus import Bus

from cocotbext.pcie.core.tlp import Tlp


class BaseBus(Bus):

    _signals = ["tdata"]
    _optional_signals = []

    def __init__(self, entity=None, prefix=None, **kwargs):
        super().__init__(entity, prefix, self._signals, optional_signals=self._optional_signals, **kwargs)

    @classmethod
    def from_entity(cls, entity, **kwargs):
        return cls(entity, **kwargs)

    @classmethod
    def from_prefix(cls, entity, prefix, **kwargs):
        return cls(entity, prefix, **kwargs)


class Series7RxBus(BaseBus):
    _signals = ["tdata", "tkeep", "tlast", "tvalid", "tready", "tuser"]


class Series7TxBus(BaseBus):
    _signals = ["tdata", "tkeep", "tlast", "tvalid", "tready", "tuser"]


# RX tuser fields
RX_TUSER_ECRC_ERR = 0
RX_TUSER_ERR_FWD = 1
RX_TUSER_BAR_HIT = 2
RX_TUSER_IS_SOF = 10
RX_TUSER_IS_EOF = 17

# TX tuser bits
TX_TUSER_ECRC_GEN = 0
TX_TUSER_ERR_FWD = 1
TX_TUSER_STR = 2
TX_TUSER_SRC_DSC = 3


def series7_hdr_size_dw(hdr):
    """Header size in DW from header DW0"""
    fmt = (hdr[0] >> 29) & 0x7
    assert fmt < 4, "TLP prefixes are not supported"
    return 4 if fmt & 0x1 else 3


def series7_dword_count(hdr):
    """Number of DWs the TLP occupies on the bus (header + payload + digest)

    Only DW0 of the header is needed. As in the Hard IP's own RX length
    tracking (axi_basic_rx_null_gen), a TLP with TD set carries one more DW
    (the ECRC digest, unless the IP is set to trim it).
    """
    fmt = (hdr[0] >> 29) & 0x7
    count = series7_hdr_size_dw(hdr)
    if fmt & 0x2:
        length = hdr[0] & 0x3ff
        if length == 0:
            length = 1024
        count += length
    if hdr[0] & (1 << 15):
        count += 1
    return count


def series7_tkeep(dw_count, lanes):
    """tkeep for a beat holding dw_count DWs starting at DW0"""
    return (2**(4*dw_count)-1) & (2**(4*lanes)-1)


class Series7PcieFrame:
    def __init__(self, frame=None):
        self.data = []
        self.bar_hit = 0
        self.err_fwd = 0
        self.ecrc_err = 0
        self.ecrc_gen = 0
        self.str = 0
        self.discontinue = 0

        if isinstance(frame, Tlp):
            assert not frame.td, "TLP digest is not supported"
            buf = frame.pack_header() + frame.get_data()
            for k in range(0, len(buf), 4):
                self.data.extend(struct.unpack_from('>L', buf, k))

        elif isinstance(frame, Series7PcieFrame):
            self.data = list(frame.data)
            self.bar_hit = frame.bar_hit
            self.err_fwd = frame.err_fwd
            self.ecrc_err = frame.ecrc_err
            self.ecrc_gen = frame.ecrc_gen
            self.str = frame.str
            self.discontinue = frame.discontinue

    @classmethod
    def from_tlp(cls, tlp):
        return cls(tlp)

    def to_tlp(self):
        buf = bytearray()
        for dw in self.data:
            buf.extend(struct.pack('>L', dw))
        hdr_len = series7_hdr_size_dw(self.data)*4
        tlp = Tlp.unpack_header(buf[:hdr_len])
        if tlp.has_data():
            tlp.data = bytearray(buf[hdr_len:])
        return tlp

    def __eq__(self, other):
        if isinstance(other, Series7PcieFrame):
            return (
                self.data == other.data and
                self.bar_hit == other.bar_hit and
                self.err_fwd == other.err_fwd and
                self.ecrc_err == other.ecrc_err and
                self.ecrc_gen == other.ecrc_gen and
                self.str == other.str and
                self.discontinue == other.discontinue
            )
        return False

    def __repr__(self):
        return (
            f"{type(self).__name__}(data=[{', '.join(f'{x:#010x}' for x in self.data)}], "
            f"bar_hit={self.bar_hit:#04x}, "
            f"err_fwd={self.err_fwd}, "
            f"ecrc_err={self.ecrc_err}, "
            f"ecrc_gen={self.ecrc_gen}, "
            f"str={self.str}, "
            f"discontinue={self.discontinue})"
        )

    def __len__(self):
        return len(self.data)


class Series7Transaction:

    _signals = ["tdata", "tkeep", "tlast", "tvalid", "tuser"]

    def __init__(self, *args, **kwargs):
        for sig in self._signals:
            if sig in kwargs:
                setattr(self, sig, kwargs[sig])
                del kwargs[sig]
            else:
                setattr(self, sig, 0)

        super().__init__(*args, **kwargs)

    def __repr__(self):
        return f"{type(self).__name__}({', '.join(f'{s}={int(getattr(self, s))}' for s in self._signals)})"


class Series7Base:

    _tuser_width = None

    def __init__(self, bus, clock, reset=None, *args, **kwargs):
        self.bus = bus
        self.clock = clock
        self.reset = reset
        if bus._name:
            self.log = logging.getLogger(f"cocotb.{bus._entity._name}.{bus._name}")
        else:
            self.log = logging.getLogger(f"cocotb.{bus._entity._name}")

        super().__init__(*args, **kwargs)

        self.active = False
        self.queue = Queue()
        self.dequeue_event = Event()
        self.idle_event = Event()
        self.idle_event.set()
        self.active_event = Event()

        self.pause = False
        self._pause_generator = None
        self._pause_cr = None

        self.queue_occupancy_bytes = 0
        self.queue_occupancy_frames = 0
        self.queue_occupancy_limit_bytes = -1
        self.queue_occupancy_limit_frames = -1

        self.width = len(self.bus.tdata)
        self.lanes = self.width // 32
        self.data_mask = 2**self.width-1

        assert self.width in {64, 128}, "only the 64-bit and 128-bit interfaces are supported"
        assert len(self.bus.tkeep) == self.width // 8
        assert len(self.bus.tlast) == 1
        assert len(self.bus.tvalid) == 1
        assert len(self.bus.tready) == 1
        assert len(self.bus.tuser) == self._tuser_width

    def count(self):
        return self.queue.qsize()

    def empty(self):
        return self.queue.empty()

    def full(self):
        if self.queue_occupancy_limit_bytes > 0 and self.queue_occupancy_bytes > self.queue_occupancy_limit_bytes:
            return True
        elif self.queue_occupancy_limit_frames > 0 and self.queue_occupancy_frames > self.queue_occupancy_limit_frames:
            return True
        else:
            return False

    def clear(self):
        while not self.queue.empty():
            self.queue.get_nowait()
        self.idle_event.set()
        self.active_event.clear()

    def set_pause_generator(self, generator=None):
        if self._pause_cr is not None:
            self._pause_cr.kill()
            self._pause_cr = None

        self._pause_generator = generator

        if self._pause_generator is not None:
            self._pause_cr = cocotb.start_soon(self._run_pause())

    def clear_pause_generator(self):
        self.set_pause_generator(None)

    async def _run_pause(self):
        clock_edge_event = RisingEdge(self.clock)

        for val in self._pause_generator:
            self.pause = val
            await clock_edge_event


class Series7SourceBase(Series7Base):
    """AXI4-Stream source: drives tdata/tkeep/tlast/tvalid/tuser, samples tready"""

    def __init__(self, bus, clock, reset=None, *args, **kwargs):
        super().__init__(bus, clock, reset, *args, **kwargs)

        self.drive_obj = None
        self.drive_sync = Event()

        self.bus.tdata.setimmediatevalue(0)
        self.bus.tkeep.setimmediatevalue(0)
        self.bus.tlast.setimmediatevalue(0)
        self.bus.tvalid.setimmediatevalue(0)
        self.bus.tuser.setimmediatevalue(0)

        cocotb.start_soon(self._run_source())
        cocotb.start_soon(self._run())

    async def _drive(self, obj):
        if self.drive_obj is not None:
            self.drive_sync.clear()
            await self.drive_sync.wait()

        self.drive_obj = obj

    async def send(self, frame):
        while self.full():
            self.dequeue_event.clear()
            await self.dequeue_event.wait()
        frame = Series7PcieFrame(frame)
        await self.queue.put(frame)
        self.idle_event.clear()
        self.queue_occupancy_bytes += len(frame)
        self.queue_occupancy_frames += 1

    def send_nowait(self, frame):
        if self.full():
            raise QueueFull()
        frame = Series7PcieFrame(frame)
        self.queue.put_nowait(frame)
        self.idle_event.clear()
        self.queue_occupancy_bytes += len(frame)
        self.queue_occupancy_frames += 1

    def idle(self):
        return self.empty() and not self.active

    async def wait(self):
        await self.idle_event.wait()

    async def _run_source(self):
        self.active = False

        clock_edge_event = RisingEdge(self.clock)

        while True:
            await clock_edge_event

            # read handshake signals
            ready_sample = self.bus.tready.value
            valid_sample = self.bus.tvalid.value

            if self.reset is not None and self.reset.value:
                self.active = False
                self.bus.tvalid.value = 0
                continue

            if (ready_sample and valid_sample) or not valid_sample:
                if self.drive_obj and not self.pause:
                    self.bus.drive(self.drive_obj)
                    self.drive_obj = None
                    self.drive_sync.set()
                    self.active = True
                else:
                    self.bus.tvalid.value = 0
                    self.active = bool(self.drive_obj)
                    if not self.drive_obj:
                        self.idle_event.set()

    async def _get_frame(self):
        frame = await self.queue.get()
        self.dequeue_event.set()
        self.queue_occupancy_bytes -= len(frame)
        self.queue_occupancy_frames -= 1
        return frame

    def _get_frame_nowait(self):
        frame = self.queue.get_nowait()
        self.dequeue_event.set()
        self.queue_occupancy_bytes -= len(frame)
        self.queue_occupancy_frames -= 1
        return frame


class Series7SinkBase(Series7Base):
    """AXI4-Stream sink: samples the bus on valid & ready, drives tready"""

    def __init__(self, bus, clock, reset=None, *args, **kwargs):
        super().__init__(bus, clock, reset, *args, **kwargs)

        self.sample_obj = None
        self.sample_sync = Event()

        self.bus.tready.setimmediatevalue(0)

        cocotb.start_soon(self._run_sink())
        cocotb.start_soon(self._run())

    def _recv(self, frame):
        if self.queue.empty():
            self.active_event.clear()
        self.queue_occupancy_bytes -= len(frame)
        self.queue_occupancy_frames -= 1
        return frame

    async def recv(self):
        frame = await self.queue.get()
        return self._recv(frame)

    def recv_nowait(self):
        frame = self.queue.get_nowait()
        return self._recv(frame)

    def idle(self):
        return not self.active

    async def wait(self, timeout=0, timeout_unit='ns'):
        if not self.empty():
            return
        if timeout:
            await First(self.active_event.wait(), Timer(timeout, timeout_unit))
        else:
            await self.active_event.wait()

    def _in_frame(self):
        return False

    async def _run_sink(self):
        clock_edge_event = RisingEdge(self.clock)

        while True:
            await clock_edge_event

            # read handshake signals
            ready_sample = self.bus.tready.value
            valid_sample = self.bus.tvalid.value

            if self.reset is not None and self.reset.value:
                self.bus.tready.value = 0
                continue

            if valid_sample and ready_sample:
                obj = Series7Transaction()
                self.bus.sample(obj)
                # the frame parser runs in its own coroutine; queue samples so
                # none is lost when it falls behind by a cycle
                self._samples.append(obj)
                self.sample_sync.set()
            elif self.check_valid_gaps and ready_sample and not valid_sample and self._in_frame():
                assert False, "protocol error: tvalid deasserted in the middle of a TLP"

            self.bus.tready.value = (not self.full() and not self.pause)

    async def _next_sample(self):
        while not self._samples:
            self.sample_sync.clear()
            await self.sample_sync.wait()
        return self._samples.pop(0)

    def _sink_frame(self, frame):
        self.queue_occupancy_bytes += len(frame)
        self.queue_occupancy_frames += 1

        self.queue.put_nowait(frame)
        self.active_event.set()


class Series7RxSource(Series7SourceBase):
    """Drives the Hard IP RX interface (m_axis_rx, Hard IP -> application).

    straddle: on the 128-bit interface, start the next TLP at DW2 of the
    beat in which the previous TLP ends at DW0 or DW1, if the next TLP is
    already queued.
    mid_start: probability (0.0 to 1.0) of starting a TLP at DW2 of an
    otherwise idle beat on the 128-bit interface.
    tvalid may drop in the middle of a TLP (pause generator).
    """

    _tuser_width = 22

    def __init__(self, bus, clock, reset=None, straddle=True, mid_start=0.0, *args, **kwargs):
        self.straddle = straddle
        self.mid_start = mid_start
        super().__init__(bus, clock, reset, *args, **kwargs)

    async def _run(self):
        frame = None
        offset = 0

        while True:
            if frame is None:
                frame = await self._get_frame()
                offset = 0
                self.log.info("TX frame: %r", frame)

            transaction = Series7Transaction()
            transaction.tvalid = 1

            pos = 0
            if offset == 0 and self.lanes == 4 and self.mid_start and random.random() < self.mid_start:
                pos = 2

            is_sof = 0
            is_eof = 0
            bar_hit = 0
            err_fwd = 0
            ecrc_err = 0

            while frame is not None and pos < self.lanes:
                if offset == 0:
                    is_sof = 0x10 | (pos*4)
                    bar_hit = frame.bar_hit
                # in a straddled beat the TLP that starts there wins
                err_fwd = frame.err_fwd

                transaction.tdata |= frame.data[offset] << 32*pos
                offset += 1
                pos += 1

                if offset >= len(frame.data):
                    # end of TLP; ecrc_err is asserted at EOF
                    is_eof = 0x10 | ((pos-1)*4+3)
                    ecrc_err = frame.ecrc_err
                    frame = None

                    if self.lanes == 2:
                        transaction.tlast = 1
                        transaction.tkeep = series7_tkeep(pos, self.lanes)
                    elif self.straddle and pos <= 2 and not self.empty():
                        # straddle: next TLP starts at DW2
                        frame = self._get_frame_nowait()
                        offset = 0
                        self.log.info("TX frame: %r", frame)
                        pos = 2

            if self.lanes == 4:
                transaction.tkeep = 0xffff
                transaction.tlast = 0
            elif not transaction.tlast:
                transaction.tkeep = 0xff

            transaction.tuser = (
                (ecrc_err << RX_TUSER_ECRC_ERR) |
                (err_fwd << RX_TUSER_ERR_FWD) |
                ((bar_hit & 0xff) << RX_TUSER_BAR_HIT) |
                (is_sof << RX_TUSER_IS_SOF) |
                (is_eof << RX_TUSER_IS_EOF)
            )

            await self._drive(transaction)


class Series7RxSink(Series7SinkBase):
    """Application-side monitor for the RX interface (m_axis_rx).

    Used in tests to stand in for the user logic. Protocol checks:
    - is_sof only at byte 0 or 8 (byte 0 only on 64-bit)
    - a TLP starts in a beat in which another one ends only after an EOF
      at byte 3 or 7, and only at byte 8
    - the DW count matches the header Length
    - 64-bit: tlast agrees with is_eof, tkeep matches the EOF position
    - 128-bit: tlast is 0 and tkeep is all ones
    """

    _tuser_width = 22

    def __init__(self, bus, clock, reset=None, check_valid_gaps=False, *args, **kwargs):
        self.check_valid_gaps = check_valid_gaps
        self._samples = []
        self._frame_open = False
        super().__init__(bus, clock, reset, *args, **kwargs)

    def _in_frame(self):
        return self._frame_open

    def _finish(self, frame):
        count = series7_dword_count(frame.data)
        assert len(frame.data) == count, \
            f"framing error: TLP has {len(frame.data)} DWs, header says {count}"
        self.log.info("RX frame: %r", frame)
        self._sink_frame(frame)

    async def _run(self):
        self.active = False
        frame = None

        while True:
            sample = await self._next_sample()
            self.active = True

            data = int(sample.tdata) & self.data_mask
            tuser = int(sample.tuser)
            tkeep = int(sample.tkeep)
            tlast = int(sample.tlast)
            dws = [(data >> 32*k) & 0xffffffff for k in range(self.lanes)]

            is_sof = (tuser >> RX_TUSER_IS_SOF) & 0x1f
            is_eof = (tuser >> RX_TUSER_IS_EOF) & 0x1f
            bar_hit = (tuser >> RX_TUSER_BAR_HIT) & 0xff
            err_fwd = (tuser >> RX_TUSER_ERR_FWD) & 1
            ecrc_err = (tuser >> RX_TUSER_ECRC_ERR) & 1

            sof = bool(is_sof & 0x10)
            eof = bool(is_eof & 0x10)
            sof_pos = (is_sof & 0xf) // 4
            eof_pos = (is_eof & 0xf) // 4

            if sof:
                assert (is_sof & 0xf) in ({0, 8} if self.lanes == 4 else {0}), \
                    f"protocol error: is_sof position {is_sof & 0xf}"
            if eof:
                assert (is_eof & 0x3) == 0x3 and eof_pos < self.lanes, \
                    f"protocol error: is_eof position {is_eof & 0xf}"

            if self.lanes == 2:
                assert tlast == int(eof), "protocol error: tlast does not match is_eof"
                if eof:
                    assert tkeep == series7_tkeep(eof_pos+1, 2), f"protocol error: tkeep {tkeep:#x} on last beat"
                else:
                    assert tkeep == 0xff, f"protocol error: tkeep {tkeep:#x} on non-last beat"
            else:
                assert tlast == 0, "protocol error: tlast set on 128-bit interface"
                assert tkeep == 0xffff, f"protocol error: tkeep {tkeep:#x} on 128-bit interface"

            eof_used = False

            if frame is not None:
                # continuation of an open TLP
                if eof:
                    if sof:
                        assert sof_pos > eof_pos, "framing error: SOF before EOF of the open TLP"
                        assert eof_pos <= 1 and sof_pos == 2, "protocol error: invalid straddle"
                    frame.data.extend(dws[:eof_pos+1])
                    frame.ecrc_err = ecrc_err
                    self._finish(frame)
                    frame = None
                    self._frame_open = False
                    eof_used = True
                else:
                    assert not sof, "framing error: SOF inside an open TLP"
                    frame.data.extend(dws)
            else:
                assert sof, "framing error: data outside of a TLP"

            if sof and frame is None:
                frame = Series7PcieFrame()
                frame.bar_hit = bar_hit
                frame.err_fwd = err_fwd
                self._frame_open = True

                if eof and not eof_used:
                    # whole TLP in this beat
                    assert eof_pos >= sof_pos, "framing error: EOF before SOF"
                    frame.data.extend(dws[sof_pos:eof_pos+1])
                    frame.ecrc_err = ecrc_err
                    self._finish(frame)
                    frame = None
                    self._frame_open = False
                else:
                    frame.data.extend(dws[sof_pos:])

            if frame is None:
                self.active = False


class Series7TxSource(Series7SourceBase):
    """Application-side driver for the TX interface (s_axis_tx).

    Used in tests to stand in for the user logic. Every TLP starts at DW0.
    frame.ecrc_gen/err_fwd/str are driven on every beat of the TLP;
    frame.discontinue drives src_dsc on the last beat.
    """

    _tuser_width = 4

    async def _run(self):
        while True:
            frame = await self._get_frame()
            self.log.info("TX frame: %r", frame)
            offset = 0

            tuser = (
                (frame.ecrc_gen << TX_TUSER_ECRC_GEN) |
                (frame.err_fwd << TX_TUSER_ERR_FWD) |
                (frame.str << TX_TUSER_STR)
            )

            while offset < len(frame.data):
                transaction = Series7Transaction()
                transaction.tvalid = 1

                count = min(self.lanes, len(frame.data)-offset)
                for k in range(count):
                    transaction.tdata |= frame.data[offset] << 32*k
                    offset += 1

                transaction.tkeep = series7_tkeep(count, self.lanes)
                transaction.tuser = tuser
                if offset >= len(frame.data):
                    transaction.tlast = 1
                    if frame.discontinue:
                        transaction.tuser |= 1 << TX_TUSER_SRC_DSC

                await self._drive(transaction)


class Series7TxSink(Series7SinkBase):
    """Monitors the Hard IP TX interface (s_axis_tx, application -> Hard IP).

    tready behaviour: with boundary_throttle (default) tready only drops
    between TLPs, as the Hard IP does; once the SOF beat is accepted the
    rest of the TLP is accepted without throttling. Set it to False to apply
    the pause generator on every beat.

    Protocol checks:
    - tkeep is all ones except on the last beat, where it covers DW0..n-1
    - tlast on the beat holding the last DW per the header Length
    - src_dsc not on the first beat
    - tvalid does not drop in the middle of a TLP (check_valid_gaps, off by
      default)

    Dropped TLPs are not queued:
    - src_dsc: counted in discontinue_count (a src_dsc beat ends the TLP)
    - str set and tvalid dropped inside the TLP: counted in err_drop_count
    """

    _tuser_width = 4

    def __init__(self, bus, clock, reset=None, check_valid_gaps=False, boundary_throttle=True, *args, **kwargs):
        self.check_valid_gaps = check_valid_gaps
        self.boundary_throttle = boundary_throttle
        self._samples = []
        self._bus_in_frame = False
        self._bus_gap = False
        self.discontinue_count = 0
        self.err_drop_count = 0
        super().__init__(bus, clock, reset, *args, **kwargs)

    async def _run_sink(self):
        clock_edge_event = RisingEdge(self.clock)
        dword_count = 0

        while True:
            await clock_edge_event

            ready_sample = self.bus.tready.value
            valid_sample = self.bus.tvalid.value

            if self.reset is not None and self.reset.value:
                self.bus.tready.value = 0
                self._bus_in_frame = False
                continue

            if valid_sample and ready_sample:
                obj = Series7Transaction()
                self.bus.sample(obj)

                # track TLP boundaries on the bus itself (the parser may lag)
                data = int(obj.tdata) & self.data_mask
                if not self._bus_in_frame:
                    dword_count = series7_dword_count([data & 0xffffffff])
                    self._bus_gap = False
                    obj.first = True
                else:
                    obj.first = False
                dword_count -= min(self.lanes, dword_count)
                dsc = bool(int(obj.tuser) & (1 << TX_TUSER_SRC_DSC))
                obj.gap = self._bus_gap
                self._bus_in_frame = not (dword_count == 0 or int(obj.tlast) or (dsc and not obj.first))

                self._samples.append(obj)
                self.sample_sync.set()
            elif ready_sample and not valid_sample and self._bus_in_frame:
                self._bus_gap = True
                if self.check_valid_gaps:
                    assert False, "protocol error: tvalid deasserted in the middle of a TLP"

            if self.boundary_throttle and self._bus_in_frame:
                self.bus.tready.value = 1
            else:
                self.bus.tready.value = (not self.full() and not self.pause)

    async def _run(self):
        self.active = False
        frame = None
        dword_count = 0

        while True:
            sample = await self._next_sample()
            self.active = True

            data = int(sample.tdata) & self.data_mask
            tuser = int(sample.tuser)
            tkeep = int(sample.tkeep)
            tlast = int(sample.tlast)
            dsc = bool(tuser & (1 << TX_TUSER_SRC_DSC))

            if frame is None:
                assert not dsc, "protocol error: src_dsc asserted on the first beat of a TLP"
                frame = Series7PcieFrame()
                frame.ecrc_gen = (tuser >> TX_TUSER_ECRC_GEN) & 1
                frame.str = (tuser >> TX_TUSER_STR) & 1
                dword_count = series7_dword_count([data & 0xffffffff])

            frame.err_fwd |= (tuser >> TX_TUSER_ERR_FWD) & 1

            count = min(self.lanes, dword_count)
            for k in range(count):
                frame.data.append((data >> 32*k) & 0xffffffff)
            dword_count -= count

            if dsc:
                frame.discontinue = 1
                self.discontinue_count += 1
                self.log.warning("TLP discontinued (src_dsc), discarding: %r", frame)
                frame = None
                self.active = False
                continue

            if dword_count == 0:
                assert tlast, "framing error: missing tlast"
                assert tkeep == series7_tkeep(count, self.lanes), \
                    f"protocol error: tkeep {tkeep:#x} on last beat, expected {series7_tkeep(count, self.lanes):#x}"

                if frame.str and sample.gap:
                    self.err_drop_count += 1
                    self.log.warning("Streamed TLP with tvalid gap, discarding: %r", frame)
                else:
                    self.log.info("RX frame: %r", frame)
                    self._sink_frame(frame)
                frame = None
                self.active = False
            else:
                assert not tlast, "framing error: early tlast"
                assert tkeep == series7_tkeep(self.lanes, self.lanes), \
                    f"protocol error: tkeep {tkeep:#x} on non-last beat"
