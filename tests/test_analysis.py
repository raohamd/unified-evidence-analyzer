from datetime import timedelta

from uea.gui.filters import TimelineFilter
from uea.gui.sample_data import sample_artifacts
from uea.reporting.analysis import activity_buckets, categories, classify


def _find(text):
    return next(a for a in sample_artifacts() if text in a.description)


def test_classify_maps_to_attack():
    found = classify(_find("Security log cleared"))
    assert [f.category for f in found] == ["Anti-forensics"]
    assert found[0].technique == "T1070.001"
    assert found[0].attack_url == "https://attack.mitre.org/techniques/T1070/001/"

    usb = classify(_find("USB device connected"))
    assert usb[0].technique == "T1052.001"

    assert classify(_find("Logon success (4624)")) == []


def test_categories_are_unique():
    found = classify(_find("sudo: jdoe"))
    cats = categories(found)
    assert cats == sorted(set(cats), key=cats.index)
    assert "Anti-forensics" in cats and "Authentication" in cats


def test_activity_buckets_cover_everything():
    arts = sample_artifacts()
    flagged = {a.artifact_id for a in arts if classify(a)}
    buckets, label = activity_buckets(arts, flagged, max_buckets=48)
    assert 1 <= len(buckets) <= 48 and label
    assert sum(b.total for b in buckets) == len(arts)
    assert sum(b.flagged for b in buckets) == len(flagged)
    step = buckets[0].end - buckets[0].start
    assert all(b.end - b.start == step for b in buckets)
    assert buckets[0].start <= min(a.timestamp for a in arts)
    assert buckets[-1].end > max(a.timestamp for a in arts)
    assert activity_buckets([], ()) == ([], "")


def test_one_bucket_when_everything_is_close():
    arts = sample_artifacts()[:2]
    arts[1].timestamp = arts[0].timestamp + timedelta(minutes=5)
    buckets, label = activity_buckets(arts)
    assert len(buckets) == 1 and label == "1 hour"


def test_flagged_and_bookmarked_filters():
    arts = sample_artifacts()
    flagged = TimelineFilter(flagged_only=True).apply(arts)
    assert flagged and all(classify(a) for a in flagged)
    assert len(flagged) < len(arts)

    marked = {arts[0].artifact_id, arts[5].artifact_id}
    got = TimelineFilter(bookmarked_only=True).apply(arts, bookmarked_ids=marked)
    assert {a.artifact_id for a in got} == marked
    assert "Bookmarked only" in TimelineFilter(bookmarked_only=True).describe()
