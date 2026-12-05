"""Read-only object graph inventory for the callback-52 continuation class."""
from __future__ import annotations
import sys
sys.setrecursionlimit(max(sys.getrecursionlimit(), 3000))
import advance_callback52_observed_20261205 as m


def main():
    obj = m.AdvanceCallback52
    print("mro_depth", len(obj.__mro__))
    print("methods", sum(1 for c in obj.__mro__ for n in c.__dict__ if n in {"observe", "native_runner", "finish"}))
    print("callback_state_fields", sum(1 for c in obj.__mro__ for n in c.__dict__ if n.startswith(("_", "started", "returned", "trace", "dispatch", "writes", "bytes"))))
    print("parent_projection_finalizer", any("finalize_ancestor" in c.__dict__ for c in obj.__mro__))


if __name__ == "__main__":
    main()
