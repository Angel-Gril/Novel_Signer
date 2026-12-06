import hashlib
import json
import pickle
import struct

from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM
from unicorn import arm64_const as arm

import checkpoint_codec
from checkpoint_codec import bind_controller, capture_cpu, restore_cpu, verify_checkpoint


class Controller:
    checkpoint_identity = "test-controller"
    checkpoint_version = "test-v1"

    def __init__(self, events):
        self.events = events

    @property
    def checkpoint_ledger_summary(self):
        return {"allocator_events": self.events}

    @property
    def checkpoint_boundary(self):
        return {"cursor": "0x100", "callback": 7}


class PickleSentinel:
    calls = 0

    def __reduce__(self):
        return (mark_pickle_load, ())


def mark_pickle_load():
    PickleSentinel.calls += 1
    return "loaded"


def main() -> None:
    cpu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    cpu.mem_map(0x100000, 0x2000)
    cpu.mem_write(0x100000, b"checkpoint-test")
    cpu.reg_write(arm.UC_ARM64_REG_X0, 0x1234)
    cpu.reg_write(arm.UC_ARM64_REG_PC, 0x100000)
    controller = Controller(0)
    compressed, metadata = capture_cpu(cpu, controller=controller,
                                       ledger_summary={"allocator_events": 0})
    verified = verify_checkpoint(compressed, metadata)
    assert verified["valid"]
    assert verified["controller_validated"] is False
    assert verified["controller_state_restored"] is False
    assert verified["resumable"] is False
    assert metadata["controller_state_serialized"] is False
    assert metadata["controller_state_restored"] is False
    assert metadata["resumable"] is False
    cpu.mem_write(0x100000, b"damaged")
    cpu.reg_write(arm.UC_ARM64_REG_X0, 0)
    restored = restore_cpu(cpu, compressed, controller=controller, metadata=metadata)
    assert cpu.mem_read(0x100000, len(b"checkpoint-test")) == b"checkpoint-test"
    assert cpu.reg_read(arm.UC_ARM64_REG_X0) == 0x1234
    assert restored["restored"] and restored["mapped_regions"] == 0 and metadata["region_count"] == 1
    assert restored["controller_bound"] is True
    assert restored["controller_validated"] is True
    assert restored["controller_state_restored"] is False
    assert restored["resumable"] is False
    try:
        restore_cpu(cpu, compressed, controller_bound=False)
    except ValueError:
        pass
    else:
        raise AssertionError("unbound restore accepted")
    try:
        restore_cpu(cpu, compressed, controller_bound=True)
    except ValueError:
        pass
    else:
        raise AssertionError("boolean-only restore accepted")
    other = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    other.mem_map(0x100000, 0x1000)
    try:
        restore_cpu(other, compressed, controller=controller, metadata=metadata)
    except ValueError:
        pass
    else:
        raise AssertionError("partial-overlap restore accepted")
    damaged = bytearray(compressed)
    damaged[-1] ^= 1
    try:
        verify_checkpoint(bytes(damaged), metadata)
    except ValueError:
        pass
    else:
        raise AssertionError("damaged checkpoint accepted")

    # Exercise the streaming path with output larger than one codec chunk.
    large = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    large.mem_map(0x200000, 0x300000)
    pattern = (b"checkpoint-streaming-" * 4096)
    large.mem_write(0x200000, pattern)
    large.reg_write(arm.UC_ARM64_REG_X0, 0xCAFE)
    large.reg_write(arm.UC_ARM64_REG_PC, 0x200000)
    large_controller = Controller(7)
    packed, large_metadata = capture_cpu(large, controller=large_controller,
                                          ledger_summary={"allocator_events": 7})
    assert verify_checkpoint(packed, large_metadata)["region_count"] == 1
    large.mem_write(0x200000, b"damaged-large")
    large.reg_write(arm.UC_ARM64_REG_X0, 0)
    restored_large = restore_cpu(large, packed, controller=large_controller,
                                 metadata=large_metadata)
    assert large.mem_read(0x200000, len(pattern)) == pattern
    assert large.reg_read(arm.UC_ARM64_REG_X0) == 0xCAFE
    assert restored_large["mapped_regions"] == 0

    # Controller state is part of the checkpoint admission protocol.
    binding = bind_controller(packed, large_controller, metadata=large_metadata)
    large_controller.events = 8
    try:
        restore_cpu(large, packed, controller=binding, metadata=large_metadata)
    except ValueError:
        pass
    else:
        raise AssertionError("controller mutation after binding accepted")
    large_controller.events = 7
    try:
        restore_cpu(large, packed, controller=Controller(8), metadata=large_metadata)
    except ValueError:
        pass
    else:
        raise AssertionError("mismatched controller state accepted")
    try:
        capture_cpu(large, controller_bound=True,
                    ledger_summary={"allocator_events": 7})
    except ValueError:
        pass
    else:
        raise AssertionError("boolean controller binding accepted")

    # Verification and binding must not deserialize CPU context before the
    # live controller has matched the checkpoint snapshot.
    sentinel_cpu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    sentinel_cpu.mem_map(0x400000, 0x1000)
    sentinel_controller = Controller(1)
    sentinel_blob, sentinel_meta = capture_cpu(sentinel_cpu, controller=sentinel_controller)
    sentinel_header, sentinel_context, sentinel_blocks = checkpoint_codec._decode(
        sentinel_blob, load_context=False)
    sentinel_context = pickle.dumps((PickleSentinel(), sentinel_context), protocol=5)
    sentinel_header_bytes = json.dumps(sentinel_header, separators=(",", ":"),
                                       sort_keys=True).encode()
    sentinel_blob = (checkpoint_codec.MAGIC
                     + struct.pack("<I", len(sentinel_header_bytes))
                     + sentinel_header_bytes
                     + struct.pack("<I", len(sentinel_context))
                     + sentinel_context
                     + b"".join(struct.pack("<Q", len(block)) + block
                                for block in sentinel_blocks))
    sentinel_meta = dict(sentinel_meta,
                         compressed_sha256=hashlib.sha256(sentinel_blob).hexdigest())
    PickleSentinel.calls = 0
    verify_checkpoint(sentinel_blob, sentinel_meta)
    bind_controller(sentinel_blob, sentinel_controller, metadata=sentinel_meta)
    assert PickleSentinel.calls == 0
    print("checkpoint_codec_roundtrip=true controller_guard=true")


if __name__ == "__main__":
    main()
