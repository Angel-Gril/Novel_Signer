from compact_replay_observers import compact_completed_observers


class Sample:
    def __init__(self):
        self.trace41 = [1]
        self.writes41 = {"x": 1}
        self.payload_bytes41 = b"payload"
        self.state41 = {"keep": True}
        self.events41 = [["alloc"]]
        self.shadow41 = bytearray(b"shadow")
        self.trace52 = [2]


def main() -> None:
    sample = Sample()
    cleared = compact_completed_observers(sample, {41, 52}, keep={52})
    assert set(cleared) == {"trace41", "writes41", "payload_bytes41"}
    assert sample.trace41 == [] and sample.writes41 == {} and sample.payload_bytes41 == b""
    assert sample.state41 == {"keep": True} and sample.events41 == [["alloc"]]
    assert sample.shadow41 == bytearray(b"shadow") and sample.trace52 == [2]
    print("replay_compactor_safe_fields=true protected_state_preserved=true")


if __name__ == "__main__":
    main()
