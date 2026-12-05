from pathlib import Path
import tempfile

from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM
from unicorn import arm64_const as arm

from checkpoint_codec import capture_cpu, restore_cpu, verify_checkpoint


def main() -> None:
    cpu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    cpu.mem_map(0x100000, 0x2000)
    cpu.mem_write(0x100000, b"checkpoint-test")
    cpu.reg_write(arm.UC_ARM64_REG_X0, 0x1234)
    cpu.reg_write(arm.UC_ARM64_REG_PC, 0x100000)
    compressed, metadata = capture_cpu(cpu, controller_bound=True,
                                       ledger_summary={"allocator_events": 0})
    assert verify_checkpoint(compressed, metadata)["valid"]
    cpu.mem_write(0x100000, b"damaged")
    cpu.reg_write(arm.UC_ARM64_REG_X0, 0)
    restored = restore_cpu(cpu, compressed, controller_bound=True)
    assert cpu.mem_read(0x100000, len(b"checkpoint-test")) == b"checkpoint-test"
    assert cpu.reg_read(arm.UC_ARM64_REG_X0) == 0x1234
    assert restored["restored"] and restored["mapped_regions"] == 0 and metadata["region_count"] == 1
    try:
        restore_cpu(cpu, compressed, controller_bound=False)
    except ValueError:
        pass
    else:
        raise AssertionError("unbound restore accepted")
    other = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    other.mem_map(0x100000, 0x1000)
    try:
        restore_cpu(other, compressed, controller_bound=True)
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
    print("checkpoint_codec_roundtrip=true controller_guard=true")


if __name__ == "__main__":
    main()
