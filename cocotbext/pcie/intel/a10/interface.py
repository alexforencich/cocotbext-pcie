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

# Intel Arria 10 Avalon-ST Hard IP for PCIe, 256-bit interface,
# single packet per cycle.
#
# Differences from the Stratix 10 H/L-tile interface (see s10/interface.py):
#
# - Payload is qword-aligned: the first payload DW sits at a bus DW position
#   whose LSB equals address bit 2, so a pad DW follows the header for
#   3DW headers with addr[2] = 0 and 4DW headers with addr[2] = 1.
#   A10PcieFrame.data holds the TLP as it appears on the bus, pad included.
# - empty counts unused qwords (2 bits), on both RX and TX.
# - BAR hit is reported as a one-hot vector, rx_st_bar[7:0], bit k = BAR k.
# - No function or VF numbering.
# - sop/eop may be 1 or 2 bits wide (2 when "multiple packets per cycle" is
#   enabled in the IP); only bit 0 is used here.

import logging
import struct

import cocotb
from cocotb.queue import Queue, QueueFull
from cocotb.triggers import RisingEdge, Timer, First, Event
from cocotb_bus.bus import Bus

from cocotbext.pcie.core.tlp import Tlp


class BaseBus(Bus):

    _signals = ["data"]
    _optional_signals = []

    def __init__(self, entity=None, prefix=None, **kwargs):
        super().__init__(entity, prefix, self._signals, optional_signals=self._optional_signals, **kwargs)

    @classmethod
    def from_entity(cls, entity, **kwargs):
        return cls(entity, **kwargs)

    @classmethod
    def from_prefix(cls, entity, prefix, **kwargs):
        return cls(entity, prefix, **kwargs)


class A10TxBus(BaseBus):
    _signals = ["data", "empty", "sop", "eop", "valid", "ready", "err"]
    _optional_signals = ["parity"]


class A10RxBus(BaseBus):
    _signals = ["data", "empty", "sop", "eop", "valid", "ready", "bar"]
    _optional_signals = ["err", "mask", "parity"]


def dword_parity(d):
    d ^= d >> 4
    d ^= d >> 2
    d ^= d >> 1
    p = d & 0x1
    if d & 0x100:
        p |= 0x2
    if d & 0x10000:
        p |= 0x4
    if d & 0x1000000:
        p |= 0x8
    return p


def a10_hdr_size_dw(hdr):
    """Header size in DW from a list of header DWs (DW0 first, as on the wire)"""
    fmt = (hdr[0] >> 29) & 0x7
    assert fmt < 4, "TLP prefixes are not supported"
    return 4 if fmt & 0x1 else 3


def a10_payload_offset(hdr):
    """Bus DW position of the first payload DW, or None for TLPs without data.

    The payload starts at the first DW position after the header whose LSB
    equals address bit 2: DW2[2] for 3DW headers (for completions that is
    Lower Address[2]), DW3[2] for 4DW headers.

        3DW, addr[2]=0 -> 4 (pad at DW3)
        3DW, addr[2]=1 -> 3
        4DW, addr[2]=0 -> 4
        4DW, addr[2]=1 -> 5 (pad at DW4)

    Messages with data follow the 4DW rule: UG 683647 sec. 5.2.1 says TLP
    data is always address-aligned, even when the header DWs hold no valid
    address.
    """
    fmt = (hdr[0] >> 29) & 0x7
    if not fmt & 0x2:
        return None
    if a10_hdr_size_dw(hdr) == 4:
        return 5 if hdr[3] & 0x4 else 4
    else:
        return 3 if hdr[2] & 0x4 else 4


def a10_pad_index(hdr):
    """Bus DW position of the pad DW, or None if there is none"""
    offset = a10_payload_offset(hdr)
    if offset is not None and offset > a10_hdr_size_dw(hdr):
        return offset - 1
    return None


def a10_bus_dword_count(hdr):
    """Number of DWs the TLP occupies on the bus, pad included"""
    offset = a10_payload_offset(hdr)
    if offset is None:
        return a10_hdr_size_dw(hdr)
    length = hdr[0] & 0x3ff
    if length == 0:
        length = 1024
    return offset + length


def a10_empty(dw_in_last_beat):
    """empty value (unused qwords) for a final beat holding the given number of DWs"""
    return (8 - dw_in_last_beat) // 2


class A10PcieFrame:
    def __init__(self, frame=None):
        self.data = []
        self.parity = []
        self.bar = 0
        self.err = 0

        if isinstance(frame, Tlp):
            hdr = frame.pack_header()
            for k in range(0, len(hdr), 4):
                self.data.extend(struct.unpack_from('>L', hdr, k))

            if a10_pad_index(self.data) is not None:
                self.data.append(0)

            data = frame.get_data()
            for k in range(0, len(data), 4):
                self.data.extend(struct.unpack_from('<L', data, k))

            self.update_parity()

        elif isinstance(frame, A10PcieFrame):
            self.data = list(frame.data)
            self.parity = list(frame.parity)
            self.bar = frame.bar
            self.err = frame.err

    @classmethod
    def from_tlp(cls, tlp):
        return cls(tlp)

    def to_tlp(self):
        hdr = bytearray()
        for dw in self.data[:a10_hdr_size_dw(self.data)]:
            hdr.extend(struct.pack('>L', dw))
        tlp = Tlp.unpack_header(hdr)

        offset = a10_payload_offset(self.data)
        if offset is not None:
            for dw in self.data[offset:]:
                tlp.data.extend(struct.pack('<L', dw))

        return tlp

    def pad_index(self):
        return a10_pad_index(self.data)

    def update_parity(self):
        self.parity = [dword_parity(d) ^ 0xf for d in self.data]

    def check_parity(self):
        return (
            self.parity == [dword_parity(d) ^ 0xf for d in self.data]
        )

    def __eq__(self, other):
        if isinstance(other, A10PcieFrame):
            return (
                self.data == other.data and
                self.parity == other.parity and
                self.bar == other.bar and
                self.err == other.err
            )
        return False

    def __repr__(self):
        return (
            f"{type(self).__name__}(data=[{', '.join(f'{x:#010x}' for x in self.data)}], "
            f"parity=[{', '.join(hex(x) for x in self.parity)}], "
            f"bar={self.bar:#04x}, "
            f"err={self.err})"
        )

    def __len__(self):
        return len(self.data)


class A10PcieTransaction:

    _signals = ["data", "empty", "sop", "eop", "valid", "err", "bar", "parity"]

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


class A10PcieBase:

    _signal_widths = {"ready": 1}

    _valid_signal = "valid"
    _ready_signal = "ready"

    _transaction_obj = A10PcieTransaction
    _frame_obj = A10PcieFrame

    def __init__(self, bus, clock, reset=None, ready_latency=0, *args, **kwargs):
        self.bus = bus
        self.clock = clock
        self.reset = reset
        self.ready_latency = ready_latency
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

        self.width = len(self.bus.data)
        self.byte_size = 32
        self.byte_lanes = self.width // self.byte_size
        self.byte_mask = 2**self.byte_size-1
        self.data_mask = 2**self.width-1
        self.par_width = self.width // 8
        self.par_mask = 2**self.par_width-1

        assert self.width == 256, "only the 256-bit interface is supported"

        assert len(self.bus.sop) in {1, 2}
        assert len(self.bus.eop) == len(self.bus.sop)
        assert len(self.bus.valid) == 1
        assert len(self.bus.empty) == 2

        if hasattr(self.bus, "err"):
            assert len(self.bus.err) == 1
        if hasattr(self.bus, "bar"):
            assert len(self.bus.bar) == 8
        if hasattr(self.bus, "mask"):
            assert len(self.bus.mask) == 1
        if hasattr(self.bus, "parity"):
            assert len(self.bus.parity) == self.par_width

    def count(self):
        return self.queue.qsize()

    def empty(self):
        return self.queue.empty()

    def clear(self):
        while not self.queue.empty():
            self.queue.get_nowait()
        self.idle_event.set()
        self.active_event.clear()

    def idle(self):
        raise NotImplementedError()

    async def wait(self):
        raise NotImplementedError()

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


class A10PcieSource(A10PcieBase):
    """Drives the Hard IP RX interface (Hard IP -> application).

    valid may drop in the middle of a TLP (pause generator); the Arria 10
    Hard IP is allowed to do that on RX.
    """

    _signal_widths = {"valid": 1, "ready": 1}

    _valid_signal = "valid"
    _ready_signal = "ready"

    _transaction_obj = A10PcieTransaction
    _frame_obj = A10PcieFrame

    def __init__(self, bus, clock, reset=None, ready_latency=0, *args, **kwargs):
        super().__init__(bus, clock, reset, ready_latency, *args, **kwargs)

        self.drive_obj = None
        self.drive_sync = Event()

        self.queue_occupancy_limit_bytes = -1
        self.queue_occupancy_limit_frames = -1

        self.bus.data.setimmediatevalue(0)
        self.bus.empty.setimmediatevalue(0)
        self.bus.sop.setimmediatevalue(0)
        self.bus.eop.setimmediatevalue(0)
        self.bus.valid.setimmediatevalue(0)

        if hasattr(self.bus, "err"):
            self.bus.err.setimmediatevalue(0)
        if hasattr(self.bus, "bar"):
            self.bus.bar.setimmediatevalue(0)
        if hasattr(self.bus, "parity"):
            self.bus.parity.setimmediatevalue(0)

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
        frame = A10PcieFrame(frame)
        await self.queue.put(frame)
        self.idle_event.clear()
        self.queue_occupancy_bytes += len(frame)
        self.queue_occupancy_frames += 1

    def send_nowait(self, frame):
        if self.full():
            raise QueueFull()
        frame = A10PcieFrame(frame)
        self.queue.put_nowait(frame)
        self.idle_event.clear()
        self.queue_occupancy_bytes += len(frame)
        self.queue_occupancy_frames += 1

    def full(self):
        if self.queue_occupancy_limit_bytes > 0 and self.queue_occupancy_bytes > self.queue_occupancy_limit_bytes:
            return True
        elif self.queue_occupancy_limit_frames > 0 and self.queue_occupancy_frames > self.queue_occupancy_limit_frames:
            return True
        else:
            return False

    def idle(self):
        return self.empty() and not self.active

    async def wait(self):
        await self.idle_event.wait()

    async def _run_source(self):
        self.active = False
        ready_delay = []

        clock_edge_event = RisingEdge(self.clock)

        while True:
            await clock_edge_event

            # read handshake signals
            ready_sample = self.bus.ready.value
            valid_sample = self.bus.valid.value

            if self.reset is not None and self.reset.value:
                self.active = False
                self.bus.valid.value = 0
                continue

            # ready delay
            if self.ready_latency > 1:
                if len(ready_delay) != (self.ready_latency-1):
                    ready_delay = [0]*(self.ready_latency-1)
                ready_delay.append(ready_sample)
                ready_sample = ready_delay.pop(0)

            if (ready_sample and valid_sample) or not valid_sample or self.ready_latency > 0:
                if self.drive_obj and not self.pause and (ready_sample or self.ready_latency == 0):
                    self.bus.drive(self.drive_obj)
                    self.drive_obj = None
                    self.drive_sync.set()
                    self.active = True
                else:
                    self.bus.valid.value = 0
                    self.active = bool(self.drive_obj)
                    if not self.drive_obj:
                        self.idle_event.set()

    async def _run(self):
        while True:
            frame = await self._get_frame()
            frame_offset = 0
            self.log.info("TX frame: %r", frame)
            first = True

            while frame is not None:
                transaction = self._transaction_obj()

                transaction.valid = 1
                if first:
                    first = False
                    transaction.sop = 1

                transaction.bar = frame.bar
                transaction.err = frame.err

                count = min(self.byte_lanes, len(frame.data)-frame_offset)
                for k in range(count):
                    transaction.data |= frame.data[frame_offset] << 32*k
                    transaction.parity |= frame.parity[frame_offset] << 4*k
                    frame_offset += 1

                if frame_offset >= len(frame.data):
                    transaction.eop = 1
                    transaction.empty = a10_empty(count)
                    frame = None

                await self._drive(transaction)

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


class A10PcieSink(A10PcieBase):
    """Monitors the Hard IP TX interface (application -> Hard IP).

    Protocol checks:
    - valid is asserted only in ready cycles (ready_latency > 0)
    - valid does not drop between sop and eop in a ready cycle
      (check_valid_gaps, on by default; the Arria 10 TX interface requires it)
    - the beat count matches the header Length plus the pad DW
    - empty on the eop beat matches the number of DWs in that beat
    - sop/eop bit 1 is never set (single packet per cycle)

    The pad DW value is not checked: it is stored in the frame as 0.
    """

    _signal_widths = {"valid": 1, "ready": 1}

    _valid_signal = "valid"
    _ready_signal = "ready"

    _transaction_obj = A10PcieTransaction
    _frame_obj = A10PcieFrame

    def __init__(self, bus, clock, reset=None, ready_latency=0, check_valid_gaps=True, *args, **kwargs):
        super().__init__(bus, clock, reset, ready_latency, *args, **kwargs)

        self.check_valid_gaps = check_valid_gaps

        self.sample_obj = None
        self.sample_sync = Event()

        self.queue_occupancy_limit_bytes = -1
        self.queue_occupancy_limit_frames = -1

        self.bus.ready.setimmediatevalue(0)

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

    def full(self):
        if self.queue_occupancy_limit_bytes > 0 and self.queue_occupancy_bytes > self.queue_occupancy_limit_bytes:
            return True
        elif self.queue_occupancy_limit_frames > 0 and self.queue_occupancy_frames > self.queue_occupancy_limit_frames:
            return True
        else:
            return False

    def idle(self):
        return not self.active

    async def wait(self, timeout=0, timeout_unit='ns'):
        if not self.empty():
            return
        if timeout:
            await First(self.active_event.wait(), Timer(timeout, timeout_unit))
        else:
            await self.active_event.wait()

    async def _run_sink(self):
        ready_delay = []
        in_frame = False

        clock_edge_event = RisingEdge(self.clock)

        while True:
            await clock_edge_event

            # read handshake signals
            ready_sample = self.bus.ready.value
            valid_sample = self.bus.valid.value

            if self.reset is not None and self.reset.value:
                self.bus.ready.value = 0
                in_frame = False
                continue

            # ready delay
            if self.ready_latency > 0:
                if len(ready_delay) != self.ready_latency:
                    ready_delay = [0]*self.ready_latency
                ready_delay.append(ready_sample)
                ready_sample = ready_delay.pop(0)

            if valid_sample and ready_sample:
                self.sample_obj = self._transaction_obj()
                self.bus.sample(self.sample_obj)
                self.sample_sync.set()

                sop = int(self.sample_obj.sop)
                eop = int(self.sample_obj.eop)
                assert not (sop | eop) & 0x2, "protocol error: sop/eop bit 1 set in single packet per cycle mode"
                if sop & 1:
                    in_frame = True
                if eop & 1:
                    in_frame = False
            else:
                if self.ready_latency > 0:
                    assert not valid_sample, "handshake error: valid asserted outside of ready cycle"
                if self.check_valid_gaps and in_frame and ready_sample:
                    assert False, "protocol error: valid deasserted between sop and eop in a ready cycle"

            self.bus.ready.value = (not self.full() and not self.pause)

    async def _run(self):
        self.active = False
        frame = None
        dword_count = 0
        pad_index = None

        while True:
            while not self.sample_obj:
                self.sample_sync.clear()
                await self.sample_sync.wait()

            self.active = True
            sample = self.sample_obj
            self.sample_obj = None

            data = int(sample.data) & self.data_mask
            if hasattr(self.bus, "parity"):
                parity = int(sample.parity) & self.par_mask
            else:
                parity = None

            if int(sample.sop) & 1:
                assert frame is None, "framing error: sop asserted in frame"
                frame = A10PcieFrame()

                hdr = [(data >> 32*k) & 0xffffffff for k in range(4)]
                dword_count = a10_bus_dword_count(hdr)
                pad_index = a10_pad_index(hdr)

                frame.err = int(sample.err) & 0x1

            assert frame is not None, "framing error: data transferred outside of frame"

            count = min(self.byte_lanes, dword_count)
            for k in range(count):
                frame.data.append((data >> 32*k) & 0xffffffff)
                if parity is not None:
                    frame.parity.append((parity >> 4*k) & 0xf)
            dword_count -= count

            if int(sample.eop) & 1:
                assert dword_count == 0, "framing error: incorrect length or early eop"
                empty = int(sample.empty) & 0x3
                assert empty == a10_empty(count), \
                    f"framing error: empty is {empty}, expected {a10_empty(count)} for {count} DW in last beat"

                if pad_index is not None:
                    # pad value is don't care; store it as 0
                    frame.data[pad_index] = 0
                    if parity is not None:
                        frame.parity[pad_index] = dword_parity(0) ^ 0xf
                if parity is None:
                    frame.update_parity()

                self.log.info("RX frame: %r", frame)
                self._sink_frame(frame)
                self.active = False
                frame = None
            else:
                assert dword_count > 0, "framing error: missing eop"

    def _sink_frame(self, frame):
        self.queue_occupancy_bytes += len(frame)
        self.queue_occupancy_frames += 1

        self.queue.put_nowait(frame)
        self.active_event.set()
