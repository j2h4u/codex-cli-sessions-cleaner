import argparse
import math
import os
import shutil
import statistics
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

import orjson
import xxhash


DEFAULT_CHUNK_SIZE = 8 * 1024 * 1024
DEFAULT_FACTOR = 100.0
DEFAULT_MIN_BYTES = 1024 * 1024
DEFAULT_BLOOM_MIB = 64


@dataclass(frozen=True)
class Outlier:
    line_number: int
    size_bytes: int
    ratio: float


@dataclass(frozen=True)
class FileReport:
    path: Path
    file_size: int
    line_count: int
    median_bytes: float
    outliers: tuple[Outlier, ...]


@dataclass(frozen=True)
class InvalidLine:
    line_number: int
    size_bytes: int
    physical_size_bytes: int


@dataclass(frozen=True)
class ValidationReport:
    path: Path
    file_size: int
    line_count: int
    invalid_lines: tuple[InvalidLine, ...]


@dataclass(frozen=True)
class RemovalReport:
    changed_files: int
    removed_lines: int
    removed_bytes: int


@dataclass(frozen=True)
class DuplicateReport:
    scanned_bytes: int
    hashed_lines: int
    hashed_bytes: int
    excluded_outliers: int
    excluded_bytes: int
    probable_duplicates: int
    probable_duplicate_bytes: int
    bloom_fill_ratio: float


class BloomFilter:
    """Fixed-memory two-probe filter for 64-bit fingerprints."""

    def __init__(self, size_bytes: int) -> None:
        if size_bytes <= 0:
            raise ValueError("Bloom filter size must be positive")
        self._bits = bytearray(size_bytes)
        self._bit_count = size_bytes * 8
        self._set_bits = 0

    @property
    def fill_ratio(self) -> float:
        return self._set_bits / self._bit_count

    def add_and_check(self, fingerprint: int) -> bool:
        first = fingerprint & 0xFFFFFFFF
        step = ((fingerprint >> 32) & 0xFFFFFFFF) | 1
        was_present = True

        for probe in range(2):
            bit = (first + probe * step) % self._bit_count
            byte_index, bit_index = divmod(bit, 8)
            mask = 1 << bit_index
            if not self._bits[byte_index] & mask:
                was_present = False
                self._bits[byte_index] |= mask
                self._set_bits += 1

        return was_present


def line_lengths(path: Path, chunk_size: int = DEFAULT_CHUNK_SIZE) -> list[int]:
    """Return byte lengths of physical lines without retaining their content."""
    lengths: list[int] = []
    pending = 0

    with path.open("rb") as source:
        while chunk := source.read(chunk_size):
            start = 0
            while True:
                newline = chunk.find(b"\n", start)
                if newline < 0:
                    pending += len(chunk) - start
                    break
                lengths.append(pending + newline - start)
                pending = 0
                start = newline + 1

    if pending > 0:
        lengths.append(pending)
    return lengths


def analyze_file(
    path: Path,
    *,
    factor: float = DEFAULT_FACTOR,
    min_bytes: int = DEFAULT_MIN_BYTES,
    limit: int = 100,
) -> FileReport:
    lengths = line_lengths(path)
    median = statistics.median(lengths) if lengths else 0.0
    outliers = []

    for line_number, size in enumerate(lengths, start=1):
        ratio = math.inf if median == 0.0 and size > 0 else size / median if median else 0.0
        if size >= min_bytes and ratio >= factor:
            outliers.append(Outlier(line_number, size, ratio))

    outliers.sort(key=lambda item: item.size_bytes, reverse=True)
    return FileReport(
        path=path,
        file_size=path.stat().st_size,
        line_count=len(lengths),
        median_bytes=median,
        outliers=tuple(outliers[:limit]),
    )


def validate_file(path: Path) -> ValidationReport:
    """Find physical lines that are not standalone JSON values."""
    invalid_lines = []
    line_count = 0

    with path.open("rb") as source:
        for line_count, physical_line in enumerate(source, start=1):
            line = physical_line.removesuffix(b"\n").removesuffix(b"\r")
            try:
                orjson.loads(line)
            except orjson.JSONDecodeError:
                invalid_lines.append(InvalidLine(line_count, len(line), len(physical_line)))

    return ValidationReport(
        path=path,
        file_size=path.stat().st_size,
        line_count=line_count,
        invalid_lines=tuple(invalid_lines),
    )


def rewrite_without_lines(path: Path, line_numbers: set[int]) -> None:
    original = path.stat()
    temporary_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb", prefix=f".{path.name}.", suffix=".tmp", dir=path.parent, delete=False
        ) as target:
            temporary_path = Path(target.name)
            with path.open("rb") as source:
                for line_number, physical_line in enumerate(source, start=1):
                    if line_number not in line_numbers:
                        target.write(physical_line)
            target.flush()
            os.fsync(target.fileno())

        current = path.stat()
        identity_changed = (current.st_dev, current.st_ino, current.st_size, current.st_mtime_ns) != (
            original.st_dev,
            original.st_ino,
            original.st_size,
            original.st_mtime_ns,
        )
        if identity_changed:
            raise RuntimeError(f"source changed while preparing replacement: {path}")

        shutil.copystat(path, temporary_path)
        if validate_file(temporary_path).invalid_lines:
            raise RuntimeError(f"replacement still contains invalid JSON lines: {path}")
        os.replace(temporary_path, path)
        temporary_path = None
        directory_descriptor = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory_descriptor)
        finally:
            os.close(directory_descriptor)
    finally:
        if temporary_path is not None and temporary_path.exists():
            temporary_path.unlink()


def remove_invalid_lines(files: list[Path]) -> RemovalReport:
    changed_files = 0
    removed_lines = 0
    removed_bytes = 0

    for path in files:
        report = validate_file(path)
        if not report.invalid_lines:
            continue
        rewrite_without_lines(path, {line.line_number for line in report.invalid_lines})
        changed_files += 1
        removed_lines += len(report.invalid_lines)
        removed_bytes += sum(line.physical_size_bytes for line in report.invalid_lines)

    return RemovalReport(changed_files, removed_lines, removed_bytes)


def find_probable_duplicates(
    files: list[Path],
    *,
    factor: float = DEFAULT_FACTOR,
    min_bytes: int = DEFAULT_MIN_BYTES,
    bloom_bytes: int = DEFAULT_BLOOM_MIB * 1024 * 1024,
) -> DuplicateReport:
    """Estimate repeated non-outlier lines with fixed working memory."""
    bloom = BloomFilter(bloom_bytes)
    scanned_bytes = 0
    hashed_lines = 0
    hashed_bytes = 0
    excluded_outliers = 0
    excluded_bytes = 0
    probable_duplicates = 0
    probable_duplicate_bytes = 0

    for path in files:
        lengths = line_lengths(path)
        median = statistics.median(lengths) if lengths else 0.0
        scanned_bytes += path.stat().st_size

        with path.open("rb") as source:
            for line_number, physical_line in enumerate(source, start=1):
                size = lengths[line_number - 1]
                ratio = math.inf if median == 0.0 and size > 0 else size / median if median else 0.0
                if size >= min_bytes and ratio >= factor:
                    excluded_outliers += 1
                    excluded_bytes += size
                    continue

                line = physical_line.removesuffix(b"\n")
                hashed_lines += 1
                hashed_bytes += len(line)
                fingerprint = xxhash.xxh3_64_intdigest(line)
                if bloom.add_and_check(fingerprint):
                    probable_duplicates += 1
                    probable_duplicate_bytes += len(line)

    return DuplicateReport(
        scanned_bytes=scanned_bytes,
        hashed_lines=hashed_lines,
        hashed_bytes=hashed_bytes,
        excluded_outliers=excluded_outliers,
        excluded_bytes=excluded_bytes,
        probable_duplicates=probable_duplicates,
        probable_duplicate_bytes=probable_duplicate_bytes,
        bloom_fill_ratio=bloom.fill_ratio,
    )


def session_files(root: Path) -> list[Path]:
    if root.is_file():
        return [root]
    return sorted(path for path in root.rglob("*.jsonl") if path.is_file())


def format_ratio(value: float) -> str:
    return "inf" if math.isinf(value) else f"{value:.1f}x"


def format_bytes(value: int) -> str:
    units = ("B", "KiB", "MiB", "GiB", "TiB")
    size = float(value)
    for unit in units[:-1]:
        if size < 1024.0:
            return f"{size:.2f} {unit}"
        size /= 1024.0
    return f"{size:.2f} {units[-1]}"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Find physical lines that are much larger than their file's median line."
    )
    parser.add_argument(
        "path",
        nargs="?",
        type=Path,
        default=Path.home() / ".codex" / "sessions",
        help="JSONL file or directory to scan (default: ~/.codex/sessions)",
    )
    parser.add_argument("--factor", type=float, default=DEFAULT_FACTOR)
    parser.add_argument("--min-bytes", type=int, default=DEFAULT_MIN_BYTES)
    parser.add_argument("--limit", type=int, default=100, help="maximum outliers per file")
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument(
        "--invalid-json",
        action="store_true",
        help="report every physical line that is not a standalone JSON value",
    )
    modes.add_argument(
        "--duplicates",
        action="store_true",
        help="estimate duplicate non-outlier lines using XXH3-64 and a Bloom filter",
    )
    modes.add_argument(
        "--remove-invalid",
        action="store_true",
        help="atomically remove physical lines that are not valid JSON",
    )
    parser.add_argument(
        "--bloom-mib",
        type=int,
        default=DEFAULT_BLOOM_MIB,
        help=f"Bloom filter memory for duplicate mode (default: {DEFAULT_BLOOM_MIB} MiB)",
    )
    return parser


def main() -> None:
    args = build_parser().parse_args()
    root = args.path.expanduser().resolve()
    if not root.exists():
        sys.stderr.write(f"error: path does not exist: {root}\n")
        raise SystemExit(2)
    if args.factor <= 0 or args.min_bytes < 0 or args.limit <= 0 or args.bloom_mib <= 0:
        sys.stderr.write(
            "error: factor, limit, and bloom-mib must be positive; "
            "min-bytes cannot be negative\n"
        )
        raise SystemExit(2)

    started = time.monotonic()
    files = session_files(root)
    scanned_bytes = 0
    outlier_count = 0
    outlier_bytes = 0
    invalid_count = 0
    invalid_bytes = 0

    if args.remove_invalid:
        removal = remove_invalid_lines(files)
        elapsed = time.monotonic() - started
        sys.stderr.write(
            f"scanned {len(files)} files in {elapsed:.2f}s; changed {removal.changed_files} files; "
            f"removed {removal.removed_lines} invalid lines totaling {removal.removed_bytes} bytes "
            f"({format_bytes(removal.removed_bytes)})\n"
        )
        return

    if args.duplicates:
        duplicates = find_probable_duplicates(
            files,
            factor=args.factor,
            min_bytes=args.min_bytes,
            bloom_bytes=args.bloom_mib * 1024 * 1024,
        )
        elapsed = time.monotonic() - started
        estimated_false_positive_rate = duplicates.bloom_fill_ratio**2
        sys.stderr.write(
            f"scanned {len(files)} files, {duplicates.scanned_bytes} bytes in {elapsed:.2f}s; "
            f"hashed {duplicates.hashed_lines} non-outlier lines; "
            f"found {duplicates.probable_duplicates} probable duplicate occurrences totaling "
            f"{duplicates.probable_duplicate_bytes} bytes "
            f"({format_bytes(duplicates.probable_duplicate_bytes)}); "
            f"excluded {duplicates.excluded_outliers} outliers totaling "
            f"{format_bytes(duplicates.excluded_bytes)}; "
            f"Bloom fill {duplicates.bloom_fill_ratio:.2%}, "
            f"estimated lookup false-positive rate {estimated_false_positive_rate:.4%}\n"
        )
        return

    for path in files:
        if args.invalid_json:
            validation = validate_file(path)
            scanned_bytes += validation.file_size
            invalid_count += len(validation.invalid_lines)
            invalid_bytes += sum(line.size_bytes for line in validation.invalid_lines)
            for line in validation.invalid_lines:
                sys.stdout.write(
                    f"{path}\tline={line.line_number}\tbytes={line.size_bytes}"
                    "\treason=invalid_json\n"
                )
            continue

        report = analyze_file(
            path,
            factor=args.factor,
            min_bytes=args.min_bytes,
            limit=args.limit,
        )
        scanned_bytes += report.file_size
        if not report.outliers:
            continue
        outlier_count += len(report.outliers)
        outlier_bytes += sum(outlier.size_bytes for outlier in report.outliers)
        for outlier in report.outliers:
            sys.stdout.write(
                f"{path}\tline={outlier.line_number}\tbytes={outlier.size_bytes}"
                f"\tmedian={report.median_bytes:.1f}\tratio={format_ratio(outlier.ratio)}\n"
            )

    elapsed = time.monotonic() - started
    if args.invalid_json:
        sys.stderr.write(
            f"scanned {len(files)} files, {scanned_bytes} bytes in {elapsed:.2f}s; "
            f"found {invalid_count} invalid JSON lines totaling {invalid_bytes} bytes "
            f"({format_bytes(invalid_bytes)})\n"
        )
        return

    sys.stderr.write(
        f"scanned {len(files)} files, {scanned_bytes} bytes in {elapsed:.2f}s; "
        f"found {outlier_count} outliers totaling {outlier_bytes} bytes "
        f"({format_bytes(outlier_bytes)})\n"
    )


if __name__ == "__main__":
    main()
