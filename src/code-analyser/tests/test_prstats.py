from analyser.prstats import MAX_BYTES, count_lines, diff_stats


def test_lines_are_counted_like_a_diff_would():
    assert count_lines("a\nb\nc\n", "a\nB\nc\nd\n") == (2, 1)
    assert count_lines("", "x\ny\n") == (2, 0)
    assert count_lines("x\ny\n", "") == (0, 2)
    assert count_lines("same\n", "same\n") == (0, 0)


def entry(path, kind="edit", **item):
    return {"changeType": kind, "item": {"path": path, "gitObjectType": "blob", **item}}


def test_a_deleted_file_counts_its_old_lines_as_removed():
    blobs = {"gone": b"1\n2\n3\n"}
    diff = {"allChangesIncluded": True, "changes": [entry("/a", "delete", objectId="gone")]}
    assert diff_stats(diff, blobs.__getitem__) == {"files": 1, "added": 0, "removed": 3}


def test_a_binary_or_oversized_file_is_listed_but_not_counted():
    blobs = {"bin": b"\x00\x01", "big": b"x\n" * (MAX_BYTES // 2 + 1), "ok": b"a\n"}
    for object_id in ("bin", "big"):
        diff = {"allChangesIncluded": True, "changes": [entry("/ok", objectId="ok", originalObjectId="ok"), entry("/f", objectId=object_id, originalObjectId="ok")]}
        assert diff_stats(diff, blobs.__getitem__) == {"files": 2, "added": None, "removed": None}


def test_a_truncated_or_huge_diff_is_not_counted_line_by_line():
    reads = []
    many = {"allChangesIncluded": True, "changes": [entry(f"/f{i}", objectId="a", originalObjectId="b") for i in range(26)]}
    assert diff_stats(many, reads.append) == {"files": 26, "added": None, "removed": None}
    cut = {"allChangesIncluded": False, "changes": [entry("/f", objectId="a", originalObjectId="b")]}
    assert diff_stats(cut, reads.append) == {"files": 1, "added": None, "removed": None} and reads == []
