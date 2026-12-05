"""Run the saved evidence and profile parsers against a synthetic corpus."""

import sys
from collections.abc import Callable
from importlib import import_module
from pathlib import Path
from random import Random
from tempfile import TemporaryDirectory

Reader = Callable[[Path], object]
SEEDS = {
    "events": "observed.jsonl",
    "findings": "expected-findings.json",
    "profile": "profile.yaml",
}
FIXTURES = (
    Path(__file__).resolve().parents[1] / "tests" / "fixtures" / "detectors" / "v1"
)


def _readers() -> dict[str, Reader]:
    from snare.event_io import read_events
    from snare.profiles import load_profile
    from snare.runs import load_findings

    def read_timeline(path: Path) -> object:
        return list(read_events(path))

    return {"events": read_timeline, "findings": load_findings, "profile": load_profile}


def _target(reader: Reader, path: Path) -> Callable[[bytes], bool]:
    def parse(data: bytes) -> bool:
        path.write_bytes(data)
        try:
            reader(path)
        except ValueError:
            # The production readers report input rejection as ValueError.
            return False
        return True

    return parse


def _smoke(readers: dict[str, Reader], work: Path) -> None:
    rng = Random(20261205)
    for name, reader in readers.items():
        filename = SEEDS[name]
        seed = (FIXTURES / filename).read_bytes()
        parse = _target(reader, work / filename)
        if not parse(seed) or parse(b"\xff"):
            raise RuntimeError(
                f"Unexpected acceptance or rejection in {name} controls."
            )
        for _ in range(128):
            offset = rng.randrange(len(seed))
            insertion = rng.randbytes(rng.randrange(1, 16))
            parse(seed[:offset] + insertion + seed[offset + 1 :])
        print(f"{name}: both controls and 128 mutations passed")


def main() -> None:
    args = sys.argv[1:]
    if args == ["--smoke"]:
        with TemporaryDirectory(prefix="snare-parser-smoke-") as directory:
            _smoke(_readers(), Path(directory))
        return
    if not args or args[0] not in SEEDS:
        raise SystemExit(
            "Usage: python fuzz/run.py --smoke | events|findings|profile [fuzzer args]"
        )

    atheris = import_module("atheris")
    with atheris.instrument_imports(
        include=[
            "snare.event_io",
            "snare.models",
            "snare.profiles",
            "snare.runs",
            "yaml.composer",
            "yaml.constructor",
            "yaml.parser",
            "yaml.scanner",
        ]
    ):
        readers = _readers()

    name, *options = args
    filename = SEEDS[name]
    with TemporaryDirectory(prefix=f"snare-fuzz-{name}-") as directory:
        work = Path(directory)
        corpus = work / "corpus"
        corpus.mkdir()
        seed = (FIXTURES / filename).read_bytes()
        (corpus / filename).write_bytes(seed)
        parse = _target(readers[name], work / filename)
        if not parse(seed):
            raise RuntimeError(f"Rejected the valid fixture for {name}.")
        atheris.Setup(
            [sys.argv[0], "-max_len=16384", *options, str(corpus)],
            atheris.instrument_func(parse),
        )
        atheris.Fuzz()


if __name__ == "__main__":
    main()
