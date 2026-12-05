"""Compare common Python and Node release numbers."""

import re


def key(value):
    value = value.split("+", 1)[0].lstrip("v")
    match = re.match(r"^(\d+(?:\.\d+)*)(.*)$", value)
    if not match:
        return ((), -1, 0)
    release = tuple(int(part) for part in match[1].split("."))
    while len(release) > 1 and release[-1] == 0:
        release = release[:-1]
    suffix = match[2].lower().lstrip(".-_")
    if not suffix:
        return (release, 3, 0)
    pre = re.match(r"(?:a|alpha|b|beta|rc|pre|dev)(?:[.-]?(\d+))?", suffix)
    if pre:
        label = re.match(r"[a-z]+", suffix)[0]
        rank = {"dev": -1, "a": 0, "alpha": 0, "b": 1, "beta": 1,
                "pre": 2, "rc": 2}[label]
        return (release, rank, int(pre[1] or 0))
    return (release, 4 if suffix.startswith("post") else 2, 0)


def compare(left, right):
    a, b = key(left), key(right)
    width = max(len(a[0]), len(b[0]))
    first = (a[0] + (0,) * (width - len(a[0])), *a[1:])
    second = (b[0] + (0,) * (width - len(b[0])), *b[1:])
    return (first > second) - (first < second)


def is_prerelease(value):
    return key(value)[1] < 3


def behind(current, latest):
    if not latest or compare(latest, current) <= 0:
        return "none"
    a, b = key(current)[0], key(latest)[0]
    a += (0,) * (3 - len(a))
    b += (0,) * (3 - len(b))
    for index, label in enumerate(("major", "minor", "patch")):
        if b[index] > a[index]:
            return label
    return "patch"
