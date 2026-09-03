from pathlib import Path

from codex_session_lines import (
    analyze_file,
    BloomFilter,
    find_probable_duplicates,
    format_bytes,
    line_lengths,
    remove_invalid_lines,
    session_files,
    validate_file,
)


def test_line_lengths_cross_chunk_boundaries(tmp_path: Path) -> None:
    source = tmp_path / "rollout.jsonl"
    source.write_bytes(b"abc\n123456\nx")

    assert line_lengths(source, chunk_size=4) == [3, 6, 1]


def test_analyze_file_finds_large_relative_outlier(tmp_path: Path) -> None:
    source = tmp_path / "rollout.jsonl"
    source.write_bytes(b"a\naa\nbb\n" + b"x" * 100 + b"\n")

    report = analyze_file(source, factor=10, min_bytes=50, limit=10)

    assert report.line_count == 4
    assert report.median_bytes == 2.0
    assert [(item.line_number, item.size_bytes, item.ratio) for item in report.outliers] == [
        (4, 100, 50.0)
    ]


def test_session_files_are_recursive_and_sorted(tmp_path: Path) -> None:
    first = tmp_path / "sessions" / "2026" / "01" / "01" / "a.jsonl"
    second = tmp_path / "sessions" / "2026" / "01" / "02" / "b.jsonl"
    first.parent.mkdir(parents=True)
    second.parent.mkdir(parents=True)
    first.write_bytes(b"{}\n")
    second.write_bytes(b"{}\n")

    assert session_files(tmp_path / "sessions") == [first, second]


def test_format_bytes_uses_binary_units() -> None:
    assert format_bytes(0) == "0.00 B"
    assert format_bytes(1024 * 1024) == "1.00 MiB"


def test_validate_file_finds_non_json_physical_lines(tmp_path: Path) -> None:
    source = tmp_path / "rollout.jsonl"
    source.write_bytes(b'{"ok":true}\nrandom garbage\n[1, 2]\n{"truncated":')

    report = validate_file(source)

    assert report.line_count == 4
    assert [(line.line_number, line.size_bytes) for line in report.invalid_lines] == [
        (2, 14),
        (4, 13),
    ]


def test_validate_file_rejects_invalid_utf8_and_accepts_json_string(tmp_path: Path) -> None:
    source = tmp_path / "rollout.jsonl"
    source.write_bytes(b'"arbitrary text"\r\n{"text":"\xff"}\n')

    report = validate_file(source)

    assert [(line.line_number, line.size_bytes) for line in report.invalid_lines] == [(2, 12)]


def test_bloom_filter_reports_repeated_fingerprint() -> None:
    bloom = BloomFilter(1024)

    assert bloom.add_and_check(12345) is False
    assert bloom.add_and_check(12345) is True
    assert bloom.fill_ratio > 0.0


def test_duplicate_scan_excludes_size_outliers(tmp_path: Path) -> None:
    first = tmp_path / "a.jsonl"
    second = tmp_path / "b.jsonl"
    ordinary = b'{"same":true}'
    outlier = b"x" * 100
    first.write_bytes(ordinary + b"\n{}\n" + outlier + b"\n")
    second.write_bytes(ordinary + b"\n[]\n" + outlier + b"\n")

    report = find_probable_duplicates(
        [first, second], factor=5, min_bytes=50, bloom_bytes=1024
    )

    assert report.hashed_lines == 4
    assert report.excluded_outliers == 2
    assert report.excluded_bytes == 200
    assert report.probable_duplicates == 1
    assert report.probable_duplicate_bytes == len(ordinary)


def test_duplicate_scan_treats_different_timestamps_as_distinct(tmp_path: Path) -> None:
    source = tmp_path / "rollout.jsonl"
    source.write_bytes(
        b'{"timestamp":"one","type":"event","payload":{}}\n'
        b'{"timestamp":"two","type":"event","payload":{}}\n'
    )

    report = find_probable_duplicates([source], bloom_bytes=1024)

    assert report.probable_duplicates == 0


def test_remove_invalid_lines_atomically_rewrites(tmp_path: Path) -> None:
    source = tmp_path / "sessions" / "rollout.jsonl"
    source.parent.mkdir()
    invalid = b'{"broken":\n'
    source.write_bytes(b'{"first":1}\n' + invalid + b'{"last":2}\n')
    source.chmod(0o640)

    report = remove_invalid_lines([source])

    assert report.changed_files == 1
    assert report.removed_lines == 1
    assert report.removed_bytes == len(invalid)
    assert source.read_bytes() == b'{"first":1}\n{"last":2}\n'
    assert source.stat().st_mode & 0o777 == 0o640


def test_remove_invalid_lines_does_nothing_when_all_lines_are_valid(tmp_path: Path) -> None:
    source = tmp_path / "rollout.jsonl"
    source.write_bytes(b'{}\n[]\n')

    report = remove_invalid_lines([source])

    assert report.changed_files == 0
