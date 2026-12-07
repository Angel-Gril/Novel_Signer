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


class StatefulController(Controller):
    checkpoint_state_schema = "test-state-v1"

    def __init__(self, events, marker):
        super().__init__(events)
        self.marker = marker
        self.imports = 0

    def checkpoint_export_state(self):
        return {"events": self.events, "marker": self.marker}

    def checkpoint_import_state(self, state):
        self.imports += 1
        self.events = state["events"]
        self.marker = state["marker"]


class BoundaryMutatingController(StatefulController):
    def checkpoint_import_state(self, state):
        super().checkpoint_import_state(state)
        if self.imports == 1:
            self.events += 1


class ExportMutatingController(StatefulController):
    def checkpoint_export_state(self):
        self.events += 1
        return super().checkpoint_export_state()


class FailingWriteCPU:
    def __init__(self, cpu):
        self.cpu = cpu
        self.failed = False

    def mem_regions(self):
        return self.cpu.mem_regions()

    def mem_read(self, address, size):
        return self.cpu.mem_read(address, size)

    def context_save(self):
        return self.cpu.context_save()

    def mem_map(self, address, size, perms):
        return self.cpu.mem_map(address, size, perms)

    def mem_unmap(self, address, size):
        return self.cpu.mem_unmap(address, size)

    def mem_write(self, address, data):
        if not self.failed:
            self.failed = True
            raise RuntimeError("synthetic CPU write failure")
        return self.cpu.mem_write(address, data)

    def context_restore(self, context):
        return self.cpu.context_restore(context)


class FailingExistingWriteCPU(FailingWriteCPU):
    def __init__(self, cpu, fail_on_call):
        super().__init__(cpu)
        self.fail_on_call = fail_on_call
        self.write_calls = 0

    def mem_write(self, address, data):
        self.write_calls += 1
        if self.write_calls == self.fail_on_call:
            self.fail_on_call = -1
            raise RuntimeError("synthetic mid-restore CPU write failure")
        return self.cpu.mem_write(address, data)


class FailingUnmapCPU(FailingWriteCPU):
    def mem_unmap(self, address, size):
        raise RuntimeError("synthetic mapping cleanup failure")


class FailingContextCPU(FailingWriteCPU):
    def __init__(self, cpu):
        super().__init__(cpu)
        self.context_failures = 1

    def context_restore(self, context):
        if self.context_failures:
            self.context_failures -= 1
            raise RuntimeError("synthetic context restore failure")
        return self.cpu.context_restore(context)


class MutatingReadCPU:
    def __init__(self, cpu, controller):
        self.cpu = cpu
        self.controller = controller
        self.mutated = False

    def context_save(self):
        return self.cpu.context_save()

    def mem_regions(self):
        return self.cpu.mem_regions()

    def mem_read(self, address, size):
        data = self.cpu.mem_read(address, size)
        if not self.mutated:
            self.controller.events += 1
            self.mutated = True
        return data


class MutatingRestoreReadCPU(MutatingReadCPU):
    """Mutate controller state while restore snapshots an existing mapping."""

    def __init__(self, cpu, controller):
        super().__init__(cpu, controller)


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

    empty_restore = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    empty_target = Controller(7)
    empty_result = restore_cpu(empty_restore, packed, controller=empty_target,
                               metadata=large_metadata)
    assert empty_result["mapped_regions"] == 1
    assert len(list(empty_restore.mem_regions())) == 1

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
    sentinel_header, sentinel_context, sentinel_blocks, sentinel_state = checkpoint_codec._decode(
        sentinel_blob, load_context=False)
    assert sentinel_state is None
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

    mutating_cpu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mutating_cpu.mem_map(0x450000, 0x1000)
    mutating_cpu.mem_write(0x450000, b"capture-mutation")
    mutating_controller = StatefulController(3, "capture")
    try:
        capture_cpu(MutatingReadCPU(mutating_cpu, mutating_controller),
                    controller=mutating_controller, include_controller_state=True)
    except ValueError:
        pass
    else:
        raise AssertionError("controller mutation during CPU capture accepted")

    # Region metadata must describe a disjoint address-space snapshot.
    overlap_header = dict(sentinel_header,
                          regions=[dict(sentinel_header["regions"][0]),
                                   dict(sentinel_header["regions"][0])])
    overlap_header_bytes = json.dumps(overlap_header, separators=(",", ":"),
                                      sort_keys=True).encode()
    overlap_blob = (checkpoint_codec.MAGIC
                    + struct.pack("<I", len(overlap_header_bytes))
                    + overlap_header_bytes
                    + struct.pack("<I", len(sentinel_context))
                    + sentinel_context
                    + b"".join(struct.pack("<Q", len(block)) + block
                               for block in sentinel_blocks * 2))
    try:
        checkpoint_codec._decode(overlap_blob, load_context=False)
    except ValueError:
        pass
    else:
        raise AssertionError("overlapping checkpoint regions accepted")

    # Opt-in state export/import is a separate, versioned JSON section.  The
    # live controller must explicitly request restoration; binding alone does
    # not mutate it.
    state_cpu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    state_cpu.mem_map(0x500000, 0x2000)
    state_cpu.mem_write(0x500000, b"stateful-checkpoint")
    source_controller = StatefulController(3, "captured")
    state_blob, state_meta = capture_cpu(
        state_cpu, controller=source_controller, include_controller_state=True)
    assert state_meta["format"] == 3
    assert state_meta["controller_state_serialized"] is True
    assert state_meta["resumable"] is True
    assert verify_checkpoint(state_blob, state_meta)["controller_state_present"] is True
    target_controller = StatefulController(3, "stale")
    target_binding = bind_controller(state_blob, target_controller, metadata=state_meta)
    assert target_controller.marker == "stale"
    # A malformed CPU context must be rejected before the controller importer
    # is called, even when the checkpoint digest is updated consistently.
    header_size = struct.unpack_from("<I", state_blob, len(checkpoint_codec.MAGIC))[0]
    context_size_offset = len(checkpoint_codec.MAGIC) + 4 + header_size
    context_size = struct.unpack_from("<I", state_blob, context_size_offset)[0]
    context_start = context_size_offset + 4
    damaged_context = (state_blob[:context_start] + b"x" * context_size
                       + state_blob[context_start + context_size:])
    damaged_context_meta = dict(
        state_meta, compressed_sha256=hashlib.sha256(damaged_context).hexdigest())
    untouched_context = StatefulController(3, "untouched-context")
    try:
        restore_cpu(state_cpu, damaged_context, controller=untouched_context,
                    metadata=damaged_context_meta, restore_controller_state=True)
    except ValueError:
        pass
    else:
        raise AssertionError("damaged CPU context accepted")
    assert untouched_context.imports == 0

    # A partial mapping overlap is also rejected before controller import.
    partial_cpu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    partial_cpu.mem_map(0x501000, 0x1000)
    partial_controller = StatefulController(3, "partial-overlap")
    partial_binding = bind_controller(state_blob, partial_controller, metadata=state_meta)
    try:
        restore_cpu(partial_cpu, state_blob, controller=partial_binding,
                    metadata=state_meta, restore_controller_state=True)
    except ValueError:
        pass
    else:
        raise AssertionError("partial-overlap state restore accepted")
    assert partial_controller.imports == 0 and partial_controller.marker == "partial-overlap"

    try:
        restore_cpu(state_cpu, state_blob, controller=target_binding, metadata=state_meta)
    except ValueError:
        pass
    else:
        raise AssertionError("state restore without explicit opt-in accepted")
    restored_state = restore_cpu(
        state_cpu, state_blob, controller=target_binding, metadata=state_meta,
        restore_controller_state=True)
    assert target_controller.events == 3 and target_controller.marker == "captured"
    assert target_controller.imports == 1
    assert restored_state["controller_state_restored"] is True
    assert restored_state["resumable"] is True
    changed_target = BoundaryMutatingController(3, "stale")
    changed_binding = bind_controller(state_blob, changed_target, metadata=state_meta)
    try:
        restore_cpu(state_cpu, state_blob, controller=changed_binding,
                    metadata=state_meta, restore_controller_state=True)
    except ValueError:
        pass
    else:
        raise AssertionError("controller boundary mutation accepted")
    assert changed_target.imports == 2 and changed_target.events == 3
    failing_base = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    failing_cpu = FailingWriteCPU(failing_base)
    failing_target = StatefulController(3, "stale-write")
    failing_binding = bind_controller(state_blob, failing_target, metadata=state_meta)
    try:
        restore_cpu(failing_cpu, state_blob, controller=failing_binding,
                    metadata=state_meta, restore_controller_state=True)
    except RuntimeError:
        pass
    else:
        raise AssertionError("CPU write failure accepted")
    assert failing_target.imports == 2 and failing_target.marker == "stale-write"
    assert list(failing_base.mem_regions()) == []
    cleanup_base = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    cleanup_cpu = FailingUnmapCPU(cleanup_base)
    cleanup_target = StatefulController(3, "cleanup")
    cleanup_binding = bind_controller(state_blob, cleanup_target, metadata=state_meta)
    try:
        restore_cpu(cleanup_cpu, state_blob, controller=cleanup_binding,
                    metadata=state_meta, restore_controller_state=True)
    except ValueError as exc:
        assert "mapping cleanup failed" in str(exc)
    else:
        raise AssertionError("mapping cleanup failure was hidden")
    assert cleanup_target.imports == 2 and cleanup_target.marker == "cleanup"
    context_base = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    context_cpu = FailingContextCPU(context_base)
    context_cpu.failed = True
    context_target = StatefulController(3, "context-failure")
    context_binding = bind_controller(state_blob, context_target, metadata=state_meta)
    try:
        restore_cpu(context_cpu, state_blob, controller=context_binding,
                    metadata=state_meta, restore_controller_state=True)
    except RuntimeError:
        pass
    else:
        raise AssertionError("context restore failure accepted")
    assert context_target.imports == 2 and context_target.marker == "context-failure"
    assert list(context_base.mem_regions()) == []

    # Existing mappings must be transactional too: a failure on the second
    # restore chunk rolls back bytes, CPU context, and imported controller
    # state.  The wrapper fails once, then permits the rollback writes.
    existing_source = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    existing_source.mem_map(0x600000, 0x1000)
    existing_source.mem_map(0x700000, 0x1000)
    existing_pattern = b"existing-mapping-checkpoint"
    existing_source.mem_write(0x600000, existing_pattern)
    existing_source.mem_write(0x700000, b"second-existing-region")
    existing_source.reg_write(arm.UC_ARM64_REG_X0, 0xBEEF)
    existing_source.reg_write(arm.UC_ARM64_REG_PC, 0x600000)
    existing_controller = StatefulController(9, "existing-captured")
    existing_blob, existing_meta = capture_cpu(
        existing_source, controller=existing_controller, include_controller_state=True)
    existing_base = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    existing_base.mem_map(0x600000, 0x1000)
    existing_base.mem_map(0x700000, 0x1000)
    stale_pattern = b"stale-existing-bytes"
    existing_base.mem_write(0x600000, stale_pattern)
    existing_base.mem_write(0x700000, b"stale-second-region")
    existing_base.reg_write(arm.UC_ARM64_REG_X0, 0x1111)
    existing_base.reg_write(arm.UC_ARM64_REG_PC, 0x600000)
    existing_target = StatefulController(9, "existing-stale")
    existing_binding = bind_controller(existing_blob, existing_target, metadata=existing_meta)
    mutating_restore = MutatingRestoreReadCPU(existing_base, existing_target)
    try:
        restore_cpu(mutating_restore, existing_blob, controller=existing_binding,
                    metadata=existing_meta, restore_controller_state=True)
    except ValueError:
        pass
    else:
        raise AssertionError("controller mutation during restore snapshot accepted")
    assert existing_target.imports == 0 and existing_target.events == 10

    # Rebind after the intentional mutation for the write-failure transaction.
    existing_target.events = 9
    existing_binding = bind_controller(existing_blob, existing_target, metadata=existing_meta)
    failing_existing = FailingExistingWriteCPU(existing_base, fail_on_call=2)
    try:
        restore_cpu(failing_existing, existing_blob, controller=existing_binding,
                    metadata=existing_meta, restore_controller_state=True)
    except (RuntimeError, ValueError):
        pass
    else:
        raise AssertionError("existing-mapping write failure accepted")
    expected_existing = b"existing-mapping-checkpoint"
    assert bytes(existing_base.mem_read(0x600000, len(expected_existing))) == expected_existing
    assert bytes(existing_base.mem_read(0x700000, len(b"stale-second-region"))) == b"stale-second-region"
    assert existing_base.reg_read(arm.UC_ARM64_REG_X0) == 0x1111
    assert existing_target.imports == 2 and existing_target.marker == "existing-stale"
    export_mutating = ExportMutatingController(3, "captured")
    try:
        capture_cpu(state_cpu, controller=export_mutating,
                    include_controller_state=True)
    except ValueError:
        pass
    else:
        raise AssertionError("controller mutation during state export accepted")
    bad_target = StatefulController(3, "stale")
    bad_target.checkpoint_state_schema = "other-schema"
    try:
        bind_controller(state_blob, bad_target, metadata=state_meta)
    except ValueError:
        pass
    else:
        raise AssertionError("mismatched state schema accepted")
    damaged_state = bytearray(state_blob)
    damaged_state[-1] ^= 1
    damaged_state_meta = dict(state_meta,
                              compressed_sha256=hashlib.sha256(damaged_state).hexdigest())
    untouched = StatefulController(3, "untouched")
    try:
        restore_cpu(state_cpu, bytes(damaged_state), controller=untouched,
                    metadata=damaged_state_meta, restore_controller_state=True)
    except ValueError:
        pass
    else:
        raise AssertionError("damaged controller state accepted")
    assert untouched.imports == 0 and untouched.marker == "untouched"
    print("checkpoint_codec_roundtrip=true controller_guard=true")


if __name__ == "__main__":
    main()
