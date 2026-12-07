"""Non-secret LC0001 temporal credential metadata.

The captured encoder and trial restrictions define the current admissible
profiles. These are implementation bounds, not advertised hardware capacity.
"""
from .group_registry import _epoch


def validate_profile(kind, profile):
    if type(profile) is not dict or set(profile) != {"category", "reference", "start", "end", "days", "from", "to"}:
        raise ValueError("invalid temporal profile fields")
    start, end = profile["start"], profile["end"]
    if not _epoch(start) or not _epoch(end) or end <= start:
        raise ValueError("invalid temporal validity")
    duration = end - start
    category, reference = profile["category"], profile["reference"]
    days, first, last = profile["days"], profile["from"], profile["to"]
    if kind == "dynamic":
        if duration != 300 or any(v is not None for v in (category, reference, days, first, last)):
            raise ValueError("invalid dynamic profile")
    elif kind == "temporary":
        if (type(category) is not int or category not in (0, 32)
                or type(reference) is not int or not 1 <= reference <= 255
                or any(type(v) is not int for v in (days, first, last))):
            raise ValueError("invalid temporary profile")
        if category == 0:
            if duration != 86400 or (days, first, last) != (0, 0, 0):
                raise ValueError("invalid one-time profile")
        elif not (600 <= duration <= 86400 and 1 <= days <= 127 and 0 <= first < last <= 1439):
            raise ValueError("invalid scheduled profile")
    else:
        raise ValueError("unsupported temporal kind")
    return profile
